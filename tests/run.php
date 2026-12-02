<?php

declare(strict_types=1);

use App\Auth\AuthService;
use App\Database;
use App\Mail\Mailer;
use App\Security\EmailTwoFactor;

spl_autoload_register(static function (string $class): void {
    $prefix = 'App\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file = dirname(__DIR__) . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $label): void
{
    global $passed, $failed;
    if ($condition) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

$tmpDir = sys_get_temp_dir() . '/php_2fa_test_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0775, true);
$sqliteFile = $tmpDir . '/test.sqlite';
$mailsDir = $tmpDir . '/mails';

Database::resetConnection();
$pdo = Database::connect([
    'driver' => 'sqlite',
    'sqlite_path' => $sqliteFile,
]);

$fakeNow = 1_750_000_000;
$clock = static function () use (&$fakeNow): int {
    return $fakeNow;
};

$twoFactor = new EmailTwoFactor(
    $pdo,
    'test-secret-pepper-1234567890',
    [
        'digits' => 6,
        'ttl_seconds' => 600,
        'max_attempts' => 3,
        'resend_cooldown' => 60,
        'max_sends_window' => 5,
        'trusted_device_days' => 30,
    ],
    $clock
);

// Usuário demo criado automaticamente pelo Database::migrateSqlite -> id = 1
$userId = 1;

// 1. Geração e armazenamento seguro (hash != texto puro)
$issued = $twoFactor->issueCode($userId, 'login', '127.0.0.1');
assertTrue(strlen($issued['code']) === 6 && ctype_digit($issued['code']), 'Gera código numérico de 6 dígitos');

$storedHash = (string) $pdo->query('SELECT code_hash FROM email_otp_codes ORDER BY id DESC LIMIT 1')->fetchColumn();
assertTrue($storedHash !== $issued['code'] && strlen($storedHash) === 64, 'Armazena apenas o HMAC-SHA256 no banco');

// 2. Isolamento de propósito (purpose binding)
$wrongPurpose = $twoFactor->verifyCode($userId, $issued['code'], 'enable_2fa');
assertTrue($wrongPurpose['ok'] === false, 'Bloqueia uso de código em finalidade diferente (purpose binding)');

// 3. Cooldown de reenvio
$cooldownBlocked = false;
try {
    $fakeNow += 15;
    $twoFactor->issueCode($userId, 'login', '127.0.0.1', enforceCooldown: true);
} catch (RuntimeException) {
    $cooldownBlocked = true;
}
assertTrue($cooldownBlocked, 'Respeita cooldown de reenvio (60s)');

// 4. Novo código invalida o anterior
$fakeNow += 50; // Total +65s -> fora do cooldown
$secondIssued = $twoFactor->issueCode($userId, 'login', '127.0.0.1', enforceCooldown: true);
$oldVerify = $twoFactor->verifyCode($userId, $issued['code'], 'login');
assertTrue($oldVerify['ok'] === false, 'Invalida código anterior ao emitir um novo');

// 5. Validação correta + uso único
$validVerify = $twoFactor->verifyCode($userId, $secondIssued['code'], 'login');
assertTrue($validVerify['ok'] === true, 'Valida código correto com sucesso');

$replayVerify = $twoFactor->verifyCode($userId, $secondIssued['code'], 'login');
assertTrue($replayVerify['ok'] === false, 'Impede reutilização do mesmo código (replay)');

// 6. Expiração por tempo (TTL)
$fakeNow += 100;
$expiringIssued = $twoFactor->issueCode($userId, 'login', '127.0.0.1', enforceCooldown: true);
$fakeNow += 601; // Passou de 600s
$expiredVerify = $twoFactor->verifyCode($userId, $expiringIssued['code'], 'login');
assertTrue($expiredVerify['ok'] === false && ($expiredVerify['reason'] ?? '') === 'expired_or_missing', 'Rejeita código expirado após TTL');

// 7. Proteção contra força bruta (max_attempts = 3)
$fakeNow += 100;
$bruteIssued = $twoFactor->issueCode($userId, 'login', '127.0.0.1', enforceCooldown: true);
$wrongCode = $bruteIssued['code'] === '000000' ? '999999' : '000000';

$twoFactor->verifyCode($userId, $wrongCode, 'login'); // Tentativa 1
$twoFactor->verifyCode($userId, $wrongCode, 'login'); // Tentativa 2
$thirdFail = $twoFactor->verifyCode($userId, $wrongCode, 'login'); // Tentativa 3 -> queima o código
assertTrue($thirdFail['ok'] === false && ($thirdFail['reason'] ?? '') === 'max_attempts', 'Bloqueia ao atingir o limite de tentativas');

$evenRightCodeAfterBurn = $twoFactor->verifyCode($userId, $bruteIssued['code'], 'login');
assertTrue($evenRightCodeAfterBurn['ok'] === false, 'Rejeita até o código correto depois que foi queimado por força bruta');

// 8. Dispositivo confiável (Trusted Device)
$device = $twoFactor->createTrustedDevice($userId, 'Mozilla/5.0 Test', '127.0.0.1');
assertTrue($twoFactor->validateTrustedDevice($userId, $device['cookie_value']) === true, 'Valida token de dispositivo confiável');
assertTrue($twoFactor->validateTrustedDevice(999, $device['cookie_value']) === false, 'Impede uso de cookie confiável por outro usuário');
$twoFactor->revokeAllTrustedDevices($userId);
assertTrue($twoFactor->validateTrustedDevice($userId, $device['cookie_value']) === false, 'Revoga dispositivos confiáveis corretamente');

// 9. Fluxo completo do AuthService (Etapa 1 -> Etapa 2 -> Trusted Cookie)
$_SESSION = [];
$fakeNow += 1000; // Limpa janela de 15 min
$mailer = new Mailer(['driver' => 'log', 'log_dir' => $mailsDir], 'Test App');
$auth = new AuthService($pdo, $twoFactor, $mailer);

$step1 = $auth->attemptLogin('demo@exemplo.com', '12345678', null, '127.0.0.1');
assertTrue($step1['status'] === 'requires_2fa' && !isset($_SESSION['user_id']), 'Etapa 1 exige 2FA sem autenticar sessão final');

$sentMails = $mailer->listLocalEmails(1);
$sentCode = (string) ($sentMails[0]['otp_preview'] ?? '');
assertTrue(strlen($sentCode) === 6, 'Mailer salva o e-mail com o código OTP localmente');

$step2 = $auth->verifyPendingTwoFactor($sentCode, rememberDevice: true, userAgent: 'TestAgent', ipAddress: '127.0.0.1');
assertTrue($step2['ok'] === true && ($_SESSION['user_id'] ?? null) === $userId, 'Etapa 2 valida OTP e autentica usuário na sessão');

$_SESSION = [];
$trustedStep1 = $auth->attemptLogin('demo@exemplo.com', '12345678', $step2['trusted_cookie']['cookie_value'], '127.0.0.1');
assertTrue($trustedStep1['status'] === 'authenticated' && ($_SESSION['user_id'] ?? null) === $userId, 'Pula 2FA quando dispositivo confiável é válido');

// Limpeza dos arquivos temporários
Database::resetConnection();
unset($pdo, $twoFactor, $auth);
$mailer->clearLocalEmails();
@rmdir($mailsDir);
foreach (glob($tmpDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpDir);

echo "\nResumo: {$passed} passaram, {$failed} falharam.\n";
exit($failed > 0 ? 1 : 0);
