<?php

declare(strict_types=1);

namespace App\Auth;

use App\Mail\Mailer;
use App\Security\EmailTwoFactor;
use PDO;
use RuntimeException;

final class AuthService
{
    public const TRUSTED_COOKIE = 'php2fa_trusted_device';
    private const PENDING_2FA_TTL = 900; // 15 minutos para concluir a etapa de 2FA

    public function __construct(
        private readonly PDO $pdo,
        private readonly EmailTwoFactor $twoFactor,
        private readonly Mailer $mailer
    ) {
    }

    /**
     * Etapa 1 do Login: valida e-mail + senha.
     * - Se o 2FA estiver desativado (ou dispositivo confiável válido), autentica direto.
     * - Se o 2FA estiver ativado, cria sessão pré-2FA e envia o código OTP por e-mail.
     *
     * @return array{status: 'authenticated'|'requires_2fa'|'invalid_credentials', message?: string}
     */
    public function attemptLogin(
        string $email,
        string $password,
        ?string $trustedCookie = null,
        ?string $ipAddress = null
    ): array {
        $normalizedEmail = mb_strtolower(trim($email));
        $stmt = $this->pdo->prepare('SELECT * FROM users WHERE email = :email LIMIT 1');
        $stmt->execute([':email' => $normalizedEmail]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, (string) $user['password_hash'])) {
            return [
                'status' => 'invalid_credentials',
                'message' => 'E-mail ou senha inválidos.',
            ];
        }

        $userId = (int) $user['id'];
        $twoFactorEnabled = (int) $user['two_factor_enabled'] === 1;

        // Se o 2FA não estiver ativo ou o navegador for um dispositivo confiável válido, entra direto
        if (!$twoFactorEnabled || $this->twoFactor->validateTrustedDevice($userId, $trustedCookie)) {
            $this->completeLoginSession($userId);
            return ['status' => 'authenticated'];
        }

        // Inicia estado pendente de 2FA (ainda NÃO está logado em $_SESSION['user_id'])
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }

        $_SESSION['2fa_pending'] = [
            'user_id' => $userId,
            'expires_at' => time() + self::PENDING_2FA_TTL,
        ];

        $issued = $this->twoFactor->issueCode($userId, 'login', $ipAddress, enforceCooldown: false);
        $this->mailer->sendOtpEmail(
            (string) $user['email'],
            (string) $user['name'],
            $issued['code'],
            $this->twoFactor->getTtlMinutes(),
            'login'
        );

        return ['status' => 'requires_2fa'];
    }

    /**
     * Etapa 2 do Login: valida o código OTP da sessão pendente e promove para sessão autenticada.
     *
     * @return array{ok: bool, message?: string, trusted_cookie?: array{cookie_value: string, expires_at: int}}
     */
    public function verifyPendingTwoFactor(
        string $code,
        bool $rememberDevice = false,
        ?string $userAgent = null,
        ?string $ipAddress = null
    ): array {
        $pendingUser = $this->getPendingTwoFactorUser();
        if ($pendingUser === null) {
            return [
                'ok' => false,
                'message' => 'Sua sessão de verificação expirou. Faça login novamente.',
            ];
        }

        $userId = (int) $pendingUser['id'];
        $result = $this->twoFactor->verifyCode($userId, $code, 'login');

        if (!$result['ok']) {
            return [
                'ok' => false,
                'message' => $result['message'] ?? 'Código inválido.',
            ];
        }

        unset($_SESSION['2fa_pending']);
        $this->completeLoginSession($userId);

        $response = ['ok' => true];
        if ($rememberDevice) {
            $response['trusted_cookie'] = $this->twoFactor->createTrustedDevice($userId, $userAgent, $ipAddress);
        }

        return $response;
    }

    /**
     * Reenvia um novo código OTP para a sessão pendente de login (respeitando cooldown).
     */
    public function resendPendingTwoFactor(?string $ipAddress = null): void
    {
        $pendingUser = $this->getPendingTwoFactorUser();
        if ($pendingUser === null) {
            throw new RuntimeException('Sessão de verificação expirada. Faça login novamente.');
        }

        $issued = $this->twoFactor->issueCode((int) $pendingUser['id'], 'login', $ipAddress, enforceCooldown: true);
        $this->mailer->sendOtpEmail(
            (string) $pendingUser['email'],
            (string) $pendingUser['name'],
            $issued['code'],
            $this->twoFactor->getTtlMinutes(),
            'login'
        );
    }

    /**
     * Envia um código OTP para confirmar que o usuário recebe e-mails antes de ativar o 2FA.
     */
    public function startEnableTwoFactor(int $userId, ?string $ipAddress = null): void
    {
        $user = $this->findUserById($userId);
        if ($user === null) {
            throw new RuntimeException('Usuário não encontrado.');
        }

        $issued = $this->twoFactor->issueCode($userId, 'enable_2fa', $ipAddress, enforceCooldown: true);
        $this->mailer->sendOtpEmail(
            (string) $user['email'],
            (string) $user['name'],
            $issued['code'],
            $this->twoFactor->getTtlMinutes(),
            'enable_2fa'
        );
    }

    /**
     * Confirma o código recebido por e-mail e ativa o 2FA na conta do usuário.
     *
     * @return array{ok: bool, message: string}
     */
    public function confirmEnableTwoFactor(int $userId, string $code): array
    {
        $result = $this->twoFactor->verifyCode($userId, $code, 'enable_2fa');
        if (!$result['ok']) {
            return [
                'ok' => false,
                'message' => $result['message'] ?? 'Código inválido.',
            ];
        }

        $stmt = $this->pdo->prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = :id');
        $stmt->execute([':id' => $userId]);

        return [
            'ok' => true,
            'message' => 'Autenticação em duas etapas (2FA) ativada com sucesso!',
        ];
    }

    /**
     * Desativa o 2FA exigindo confirmação da senha atual do usuário e revoga dispositivos confiáveis.
     *
     * @return array{ok: bool, message: string}
     */
    public function disableTwoFactor(int $userId, string $currentPassword): array
    {
        $user = $this->findUserById($userId);
        if ($user === null || !password_verify($currentPassword, (string) $user['password_hash'])) {
            return [
                'ok' => false,
                'message' => 'Senha atual incorreta. Não foi possível desativar o 2FA.',
            ];
        }

        $stmt = $this->pdo->prepare('UPDATE users SET two_factor_enabled = 0 WHERE id = :id');
        $stmt->execute([':id' => $userId]);
        $this->twoFactor->revokeAllTrustedDevices($userId);

        return [
            'ok' => true,
            'message' => '2FA desativado e dispositivos confiáveis revogados.',
        ];
    }

    /**
     * Cadastra um novo usuário para testes rápidos.
     *
     * @return array{ok: bool, message: string, user_id?: int}
     */
    public function register(string $name, string $email, string $password): array
    {
        $name = trim($name);
        $normalizedEmail = mb_strtolower(trim($email));

        if ($name === '' || !filter_var($normalizedEmail, FILTER_VALIDATE_EMAIL)) {
            return ['ok' => false, 'message' => 'Informe um nome e um e-mail válidos.'];
        }

        if (mb_strlen($password) < 6) {
            return ['ok' => false, 'message' => 'A senha deve ter pelo menos 6 caracteres.'];
        }

        $stmtCheck = $this->pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
        $stmtCheck->execute([':email' => $normalizedEmail]);
        if ($stmtCheck->fetch()) {
            return ['ok' => false, 'message' => 'Este e-mail já está cadastrado.'];
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO users (name, email, password_hash, two_factor_enabled, created_at)
             VALUES (:name, :email, :hash, 1, :created_at)'
        );
        $stmt->execute([
            ':name' => $name,
            ':email' => $normalizedEmail,
            ':hash' => password_hash($password, PASSWORD_DEFAULT),
            ':created_at' => time(),
        ]);

        return [
            'ok' => true,
            'message' => 'Conta criada com 2FA por e-mail habilitado! Faça login para testar.',
            'user_id' => (int) $this->pdo->lastInsertId(),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getAuthenticatedUser(): ?array
    {
        $userId = $_SESSION['user_id'] ?? null;
        if (!is_int($userId)) {
            return null;
        }

        return $this->findUserById($userId);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getPendingTwoFactorUser(): ?array
    {
        $pending = $_SESSION['2fa_pending'] ?? null;
        if (!is_array($pending) || empty($pending['user_id']) || empty($pending['expires_at'])) {
            return null;
        }

        if ((int) $pending['expires_at'] < time()) {
            unset($_SESSION['2fa_pending']);
            return null;
        }

        return $this->findUserById((int) $pending['user_id']);
    }

    public function logout(): void
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            if (ini_get('session.use_cookies')) {
                $params = session_get_cookie_params();
                setcookie(
                    session_name(),
                    '',
                    time() - 42000,
                    $params['path'],
                    $params['domain'],
                    $params['secure'],
                    $params['httponly']
                );
            }
            session_destroy();
        }
    }

    public static function maskEmail(string $email): string
    {
        if (!str_contains($email, '@')) {
            return $email;
        }
        [$local, $domain] = explode('@', $email, 2);
        $len = mb_strlen($local);
        if ($len <= 2) {
            return mb_substr($local, 0, 1) . '***@' . $domain;
        }

        return mb_substr($local, 0, 2) . str_repeat('*', min(5, $len - 2)) . '@' . $domain;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUserById(int $userId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $row = $stmt->fetch();

        return $row ?: null;
    }

    private function completeLoginSession(int $userId): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
        $_SESSION['user_id'] = $userId;
        $_SESSION['logged_in_at'] = time();
    }
}
