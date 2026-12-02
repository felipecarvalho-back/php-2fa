<?php

declare(strict_types=1);

use App\Auth\AuthService;
use App\Database;
use App\Mail\Mailer;
use App\Security\EmailTwoFactor;

// Autoloader simples compatível com PSR-4 para o namespace App\ -> src/
spl_autoload_register(static function (string $class): void {
    $prefix = 'App\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $file = __DIR__ . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

$config = require __DIR__ . '/config/config.php';

if (session_status() === PHP_SESSION_NONE && PHP_SAPI !== 'cli') {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((int) ($_SERVER['SERVER_PORT'] ?? 80) === 443);

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

$pdo = Database::connect($config['db']);
$mailer = new Mailer($config['mail'], $config['app']['name']);
$twoFactor = new EmailTwoFactor($pdo, $config['app']['secret'], $config['otp']);
$auth = new AuthService($pdo, $twoFactor, $mailer);

/**
 * Helper para escapar strings no HTML com segurança contra XSS.
 */
function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

/**
 * Helper para obter o IP do cliente.
 */
function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
}
