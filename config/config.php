<?php

declare(strict_types=1);

/**
 * Carrega variáveis de um arquivo .env simples (se existir) sem dependências externas.
 */
$envFile = dirname(__DIR__) . '/.env';
if (is_file($envFile)) {
    $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
            continue;
        }
        [$key, $value] = explode('=', $line, 2);
        $key = trim($key);
        $value = trim($value, " \t\n\r\0\x0B\"'");
        if (getenv($key) === false) {
            putenv("{$key}={$value}");
            $_ENV[$key] = $value;
        }
    }
}

$env = static fn(string $key, mixed $default = null): mixed => $_ENV[$key] ?? (getenv($key) !== false ? getenv($key) : $default);

return [
    'app' => [
        'name' => (string) $env('APP_NAME', 'PHP 2FA Base'),
        'secret' => (string) $env('APP_SECRET', 'dev-secret-change-in-production-9f8e7d6c5b4a3210'),
        'env' => (string) $env('APP_ENV', 'local'),
    ],
    'db' => [
        'driver' => (string) $env('DB_DRIVER', 'sqlite'),
        'sqlite_path' => dirname(__DIR__) . '/' . ltrim((string) $env('DB_SQLITE_PATH', 'storage/database.sqlite'), '/\\'),
        'mysql' => [
            'host' => (string) $env('DB_HOST', '127.0.0.1'),
            'port' => (int) $env('DB_PORT', 3306),
            'dbname' => (string) $env('DB_NAME', 'php_2fa'),
            'user' => (string) $env('DB_USER', 'root'),
            'pass' => (string) $env('DB_PASS', ''),
        ],
    ],
    'otp' => [
        'digits' => (int) $env('OTP_DIGITS', 6),
        'ttl_seconds' => (int) $env('OTP_TTL_SECONDS', 600), // 10 minutos
        'max_attempts' => (int) $env('OTP_MAX_ATTEMPTS', 5),
        'resend_cooldown' => (int) $env('OTP_RESEND_COOLDOWN_SECONDS', 60),
        'max_sends_window' => (int) $env('OTP_MAX_SENDS_PER_15_MIN', 5),
        'trusted_device_days' => (int) $env('TRUSTED_DEVICE_DAYS', 30),
    ],
    'mail' => [
        'driver' => (string) $env('MAIL_DRIVER', 'log'), // 'log' ou 'smtp'
        'log_dir' => dirname(__DIR__) . '/storage/mails',
        'from_address' => (string) $env('MAIL_FROM_ADDRESS', 'no-reply@localhost.test'),
        'from_name' => (string) $env('MAIL_FROM_NAME', 'Segurança - PHP 2FA'),
        'smtp' => [
            'host' => (string) $env('SMTP_HOST', 'smtp.gmail.com'),
            'port' => (int) $env('SMTP_PORT', 587),
            'encryption' => (string) $env('SMTP_ENCRYPTION', 'tls'), // 'tls', 'ssl' ou ''
            'username' => (string) $env('SMTP_USERNAME', ''),
            'password' => (string) $env('SMTP_PASSWORD', ''),
            'timeout' => 15,
        ],
    ],
];
