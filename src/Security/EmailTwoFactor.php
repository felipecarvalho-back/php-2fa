<?php

declare(strict_types=1);

namespace App\Security;

use Closure;
use PDO;
use RuntimeException;

/**
 * Serviço principal de 2FA por E-mail (OTP temporário).
 *
 * Boas práticas aplicadas:
 * - Geração criptograficamente segura com random_int()
 * - Código nunca é salvo em texto puro (HMAC-SHA256 vinculado ao user_id + purpose)
 * - Comparação em tempo constante com hash_equals()
 * - Expiração curta (padrão: 10 min) e uso único
 * - Limite de tentativas por código contra força bruta (padrão: 5)
 * - Cooldown de reenvio (padrão: 60s) e limite por janela de 15 min
 * - Suporte opcional a "Dispositivo Confiável" (selector + validator hash)
 */
final class EmailTwoFactor
{
    private int $digits;
    private int $ttlSeconds;
    private int $maxAttempts;
    private int $resendCooldown;
    private int $maxSendsWindow;
    private int $trustedDeviceDays;
    private Closure $clock;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(
        private readonly PDO $pdo,
        private readonly string $secretPepper,
        array $options = [],
        ?Closure $clock = null
    ) {
        $this->digits = max(4, min(8, (int) ($options['digits'] ?? 6)));
        $this->ttlSeconds = max(60, (int) ($options['ttl_seconds'] ?? 600));
        $this->maxAttempts = max(1, (int) ($options['max_attempts'] ?? 5));
        $this->resendCooldown = max(0, (int) ($options['resend_cooldown'] ?? 60));
        $this->maxSendsWindow = max(1, (int) ($options['max_sends_window'] ?? 5));
        $this->trustedDeviceDays = max(1, (int) ($options['trusted_device_days'] ?? 30));
        $this->clock = $clock ?? static fn(): int => time();
    }

    /**
     * Gera um novo código OTP para o usuário, invalidando códigos anteriores não utilizados.
     *
     * @return array{code: string, expires_at: int, ttl_seconds: int, cooldown_seconds: int}
     */
    public function issueCode(
        int $userId,
        string $purpose = 'login',
        ?string $ipAddress = null,
        bool $enforceCooldown = true
    ): array {
        $now = ($this->clock)();

        if ($enforceCooldown) {
            $waitSeconds = $this->secondsUntilResend($userId, $purpose);
            if ($waitSeconds > 0) {
                throw new RuntimeException(
                    "Aguarde {$waitSeconds}s antes de solicitar um novo código."
                );
            }
        }

        // Limite de envios nos últimos 15 minutos contra abuso / email bombing
        $windowStart = $now - 900;
        $stmtWindow = $this->pdo->prepare(
            'SELECT COUNT(*) FROM email_otp_codes
             WHERE user_id = :uid AND purpose = :purpose AND created_at >= :window_start'
        );
        $stmtWindow->execute([
            ':uid' => $userId,
            ':purpose' => $purpose,
            ':window_start' => $windowStart,
        ]);

        if ((int) $stmtWindow->fetchColumn() >= $this->maxSendsWindow) {
            throw new RuntimeException(
                'Muitos códigos solicitados em pouco tempo. Aguarde alguns minutos e tente novamente.'
            );
        }

        // Invalida códigos anteriores pendentes para o mesmo propósito
        $stmtInvalidate = $this->pdo->prepare(
            'UPDATE email_otp_codes
             SET used_at = :now
             WHERE user_id = :uid AND purpose = :purpose AND used_at IS NULL'
        );
        $stmtInvalidate->execute([
            ':now' => $now,
            ':uid' => $userId,
            ':purpose' => $purpose,
        ]);

        $maxNumber = (10 ** $this->digits) - 1;
        $code = str_pad((string) random_int(0, $maxNumber), $this->digits, '0', STR_PAD_LEFT);
        $codeHash = $this->hashCode($userId, $purpose, $code);
        $expiresAt = $now + $this->ttlSeconds;

        $stmtInsert = $this->pdo->prepare(
            'INSERT INTO email_otp_codes (user_id, purpose, code_hash, attempts, expires_at, ip_address, created_at)
             VALUES (:uid, :purpose, :code_hash, 0, :expires_at, :ip, :created_at)'
        );
        $stmtInsert->execute([
            ':uid' => $userId,
            ':purpose' => $purpose,
            ':code_hash' => $codeHash,
            ':expires_at' => $expiresAt,
            ':ip' => $ipAddress,
            ':created_at' => $now,
        ]);

        return [
            'code' => $code,
            'expires_at' => $expiresAt,
            'ttl_seconds' => $this->ttlSeconds,
            'cooldown_seconds' => $this->resendCooldown,
        ];
    }

    /**
     * Valida o código digitado pelo usuário.
     *
     * @return array{ok: bool, reason?: string, message?: string}
     */
    public function verifyCode(int $userId, string $inputCode, string $purpose = 'login'): array
    {
        $now = ($this->clock)();
        $cleanCode = preg_replace('/\D+/', '', $inputCode) ?? '';

        if (strlen($cleanCode) !== $this->digits) {
            return [
                'ok' => false,
                'reason' => 'invalid_format',
                'message' => "Informe os {$this->digits} dígitos do código enviado ao seu e-mail.",
            ];
        }

        $stmt = $this->pdo->prepare(
            'SELECT id, code_hash, attempts, expires_at
             FROM email_otp_codes
             WHERE user_id = :uid AND purpose = :purpose AND used_at IS NULL
             ORDER BY id DESC
             LIMIT 1'
        );
        $stmt->execute([
            ':uid' => $userId,
            ':purpose' => $purpose,
        ]);
        $row = $stmt->fetch();

        if (!$row || (int) $row['expires_at'] < $now) {
            return [
                'ok' => false,
                'reason' => 'expired_or_missing',
                'message' => 'Código expirado ou inexistente. Solicite o envio de um novo código.',
            ];
        }

        $attempts = (int) $row['attempts'];
        if ($attempts >= $this->maxAttempts) {
            return [
                'ok' => false,
                'reason' => 'max_attempts',
                'message' => 'Número máximo de tentativas excedido. Solicite um novo código.',
            ];
        }

        $expectedHash = $this->hashCode($userId, $purpose, $cleanCode);

        if (!hash_equals((string) $row['code_hash'], $expectedHash)) {
            $newAttempts = $attempts + 1;
            $burned = $newAttempts >= $this->maxAttempts;

            $stmtFail = $this->pdo->prepare(
                'UPDATE email_otp_codes
                 SET attempts = :attempts, used_at = :used_at
                 WHERE id = :id'
            );
            $stmtFail->execute([
                ':attempts' => $newAttempts,
                ':used_at' => $burned ? $now : null,
                ':id' => $row['id'],
            ]);

            if ($burned) {
                return [
                    'ok' => false,
                    'reason' => 'max_attempts',
                    'message' => 'Código invalidado por excesso de tentativas incorretas. Solicite um novo código.',
                ];
            }

            $remaining = $this->maxAttempts - $newAttempts;
            return [
                'ok' => false,
                'reason' => 'mismatch',
                'message' => "Código incorreto. Tentativas restantes: {$remaining}.",
            ];
        }

        // Marca o código como utilizado de forma atômica
        $stmtConsume = $this->pdo->prepare(
            'UPDATE email_otp_codes
             SET used_at = :now
             WHERE id = :id AND used_at IS NULL'
        );
        $stmtConsume->execute([
            ':now' => $now,
            ':id' => $row['id'],
        ]);

        if ($stmtConsume->rowCount() !== 1) {
            return [
                'ok' => false,
                'reason' => 'already_used',
                'message' => 'Este código já foi utilizado.',
            ];
        }

        return ['ok' => true];
    }

    /**
     * Retorna quantos segundos faltam para permitir o reenvio do código (0 = liberado).
     */
    public function secondsUntilResend(int $userId, string $purpose = 'login'): int
    {
        if ($this->resendCooldown <= 0) {
            return 0;
        }

        $now = ($this->clock)();
        $stmt = $this->pdo->prepare(
            'SELECT created_at
             FROM email_otp_codes
             WHERE user_id = :uid AND purpose = :purpose
             ORDER BY id DESC
             LIMIT 1'
        );
        $stmt->execute([
            ':uid' => $userId,
            ':purpose' => $purpose,
        ]);
        $lastCreatedAt = $stmt->fetchColumn();

        if ($lastCreatedAt === false) {
            return 0;
        }

        $elapsed = $now - (int) $lastCreatedAt;
        return max(0, $this->resendCooldown - $elapsed);
    }

    /**
     * Cria um token de dispositivo confiável ("Lembrar este navegador por X dias").
     *
     * @return array{cookie_value: string, expires_at: int}
     */
    public function createTrustedDevice(int $userId, ?string $userAgent = null, ?string $ipAddress = null): array
    {
        $now = ($this->clock)();
        $selector = bin2hex(random_bytes(12));  // 24 caracteres
        $validator = bin2hex(random_bytes(32)); // 64 caracteres
        $validatorHash = hash('sha256', $validator);
        $expiresAt = $now + ($this->trustedDeviceDays * 86400);

        $stmt = $this->pdo->prepare(
            'INSERT INTO trusted_devices (user_id, selector, validator_hash, user_agent, ip_address, last_used_at, expires_at, created_at)
             VALUES (:uid, :selector, :validator_hash, :ua, :ip, :now, :expires_at, :created_at)'
        );
        $stmt->execute([
            ':uid' => $userId,
            ':selector' => $selector,
            ':validator_hash' => $validatorHash,
            ':ua' => $userAgent !== null ? mb_substr($userAgent, 0, 255) : null,
            ':ip' => $ipAddress,
            ':now' => $now,
            ':expires_at' => $expiresAt,
            ':created_at' => $now,
        ]);

        return [
            'cookie_value' => "{$selector}:{$validator}",
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * Verifica se o token do cookie corresponde a um dispositivo confiável válido para o usuário.
     */
    public function validateTrustedDevice(int $userId, ?string $cookieValue): bool
    {
        if ($cookieValue === null || !str_contains($cookieValue, ':')) {
            return false;
        }

        [$selector, $validator] = explode(':', $cookieValue, 2);
        if (strlen($selector) !== 24 || strlen($validator) !== 64) {
            return false;
        }

        $now = ($this->clock)();
        $stmt = $this->pdo->prepare(
            'SELECT id, user_id, validator_hash, expires_at
             FROM trusted_devices
             WHERE selector = :selector
             LIMIT 1'
        );
        $stmt->execute([':selector' => $selector]);
        $device = $stmt->fetch();

        if (!$device) {
            return false;
        }

        if ((int) $device['user_id'] !== $userId || (int) $device['expires_at'] < $now) {
            return false;
        }

        $actualHash = hash('sha256', $validator);
        if (!hash_equals((string) $device['validator_hash'], $actualHash)) {
            return false;
        }

        $stmtTouch = $this->pdo->prepare(
            'UPDATE trusted_devices SET last_used_at = :now WHERE id = :id'
        );
        $stmtTouch->execute([
            ':now' => $now,
            ':id' => $device['id'],
        ]);

        return true;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTrustedDevices(int $userId): array
    {
        $now = ($this->clock)();
        $stmt = $this->pdo->prepare(
            'SELECT id, selector, user_agent, ip_address, last_used_at, expires_at, created_at
             FROM trusted_devices
             WHERE user_id = :uid AND expires_at >= :now
             ORDER BY last_used_at DESC'
        );
        $stmt->execute([
            ':uid' => $userId,
            ':now' => $now,
        ]);

        return $stmt->fetchAll();
    }

    public function revokeAllTrustedDevices(int $userId): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM trusted_devices WHERE user_id = :uid');
        $stmt->execute([':uid' => $userId]);
    }

    public function getDigits(): int
    {
        return $this->digits;
    }

    public function getTtlMinutes(): int
    {
        return (int) ceil($this->ttlSeconds / 60);
    }

    public function getTrustedDeviceDays(): int
    {
        return $this->trustedDeviceDays;
    }

    private function hashCode(int $userId, string $purpose, string $code): string
    {
        return hash_hmac('sha256', "{$userId}:{$purpose}:{$code}", $this->secretPepper);
    }
}
