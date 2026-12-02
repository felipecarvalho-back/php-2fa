<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use App\Auth\AuthService;
use App\Security\Csrf;

if ($auth->getAuthenticatedUser() !== null) {
    header('Location: index.php');
    exit;
}

$error = null;
$success = null;
$activeTab = ($_GET['tab'] ?? 'login') === 'register' ? 'register' : 'login';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Csrf::verify($_POST['_csrf'] ?? null)) {
        $error = 'Sessão inválida (CSRF). Atualize a página e tente novamente.';
    } else {
        $action = (string) ($_POST['action'] ?? 'login');

        if ($action === 'register') {
            $activeTab = 'register';
            $reg = $auth->register(
                (string) ($_POST['name'] ?? ''),
                (string) ($_POST['email'] ?? ''),
                (string) ($_POST['password'] ?? '')
            );
            if ($reg['ok']) {
                $success = $reg['message'];
                $activeTab = 'login';
            } else {
                $error = $reg['message'];
            }
        } else {
            $email = (string) ($_POST['email'] ?? '');
            $password = (string) ($_POST['password'] ?? '');
            $trustedCookie = $_COOKIE[AuthService::TRUSTED_COOKIE] ?? null;

            try {
                $result = $auth->attemptLogin($email, $password, $trustedCookie, client_ip());

                if ($result['status'] === 'authenticated') {
                    header('Location: index.php');
                    exit;
                }

                if ($result['status'] === 'requires_2fa') {
                    header('Location: verify-2fa.php');
                    exit;
                }

                $error = $result['message'] ?? 'Credenciais inválidas.';
            } catch (Throwable $e) {
                $error = $e->getMessage();
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Entrar &bull; <?= e($config['app']['name']) ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<div class="auth-wrapper">
    <div class="card">
        <span class="brand-badge">PHP 2FA por E-mail</span>

        <?php if ($activeTab === 'login'): ?>
            <h1>Acessar conta</h1>
            <p class="subtitle">Informe seu e-mail e senha. Se o 2FA estiver ativo, enviaremos um código de 6 dígitos.</p>
        <?php else: ?>
            <h1>Criar conta de teste</h1>
            <p class="subtitle">Novas contas já nascem com o 2FA por e-mail ativado por padrão.</p>
        <?php endif; ?>

        <?php if ($error !== null): ?>
            <div class="alert alert-error"><?= e($error) ?></div>
        <?php endif; ?>

        <?php if ($success !== null): ?>
            <div class="alert alert-success"><?= e($success) ?></div>
        <?php endif; ?>

        <?php if ($activeTab === 'login'): ?>
            <form method="post" action="login.php">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="login">

                <div class="form-group">
                    <label for="email">E-mail</label>
                    <input type="email" id="email" name="email" required autofocus
                           value="<?= e($_POST['email'] ?? 'demo@exemplo.com') ?>">
                </div>

                <div class="form-group">
                    <label for="password">Senha</label>
                    <input type="password" id="password" name="password" required
                           value="<?= isset($_POST['email']) ? '' : '12345678' ?>">
                </div>

                <button type="submit" class="btn btn-primary">Continuar</button>
            </form>

            <div class="demo-box">
                <strong>Conta Demo pronta:</strong><br>
                E-mail: <code>demo@exemplo.com</code> &bull; Senha: <code>12345678</code>
                <?php if ($mailer->isLogDriver()): ?>
                    <div style="margin-top:6px;">
                        Modo <code>MAIL_DRIVER=log</code> ativo &mdash;
                        <a href="dev-mailbox.php" target="_blank" class="text-link">Abrir Caixa de E-mail Local</a>
                    </div>
                <?php endif; ?>
            </div>

            <hr class="divider">
            <p class="muted" style="text-align:center;margin:0;">
                Não tem conta? <a href="login.php?tab=register" class="text-link">Criar conta de teste</a>
            </p>
        <?php else: ?>
            <form method="post" action="login.php?tab=register">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="register">

                <div class="form-group">
                    <label for="name">Nome</label>
                    <input type="text" id="name" name="name" required autofocus
                           value="<?= e($_POST['name'] ?? '') ?>">
                </div>

                <div class="form-group">
                    <label for="reg_email">E-mail</label>
                    <input type="email" id="reg_email" name="email" required
                           value="<?= e($_POST['email'] ?? '') ?>">
                </div>

                <div class="form-group">
                    <label for="reg_password">Senha (mínimo 6 caracteres)</label>
                    <input type="password" id="reg_password" name="password" required minlength="6">
                </div>

                <button type="submit" class="btn btn-primary">Cadastrar</button>
            </form>

            <hr class="divider">
            <p class="muted" style="text-align:center;margin:0;">
                Já possui conta? <a href="login.php" class="text-link">Voltar ao login</a>
            </p>
        <?php endif; ?>
    </div>
</div>
</body>
</html>
