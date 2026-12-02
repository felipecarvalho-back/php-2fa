<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use App\Auth\AuthService;
use App\Security\Csrf;

if ($auth->getAuthenticatedUser() !== null) {
    header('Location: index.php');
    exit;
}

$pendingUser = $auth->getPendingTwoFactorUser();
if ($pendingUser === null) {
    header('Location: login.php');
    exit;
}

$error = null;
$success = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Csrf::verify($_POST['_csrf'] ?? null)) {
        $error = 'Sessão inválida (CSRF). Atualize a página e tente novamente.';
    } else {
        $action = (string) ($_POST['action'] ?? 'verify');

        if ($action === 'resend') {
            try {
                $auth->resendPendingTwoFactor(client_ip());
                $success = 'Um novo código foi enviado para o seu e-mail.';
            } catch (Throwable $e) {
                $error = $e->getMessage();
            }
        } elseif ($action === 'cancel') {
            unset($_SESSION['2fa_pending']);
            header('Location: login.php');
            exit;
        } else {
            $code = (string) ($_POST['code'] ?? '');
            $remember = !empty($_POST['remember_device']);
            $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? null;

            $result = $auth->verifyPendingTwoFactor($code, $remember, $userAgent, client_ip());
            if ($result['ok']) {
                if (!empty($result['trusted_cookie'])) {
                    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                        || ((int) ($_SERVER['SERVER_PORT'] ?? 80) === 443);

                    setcookie(AuthService::TRUSTED_COOKIE, $result['trusted_cookie']['cookie_value'], [
                        'expires' => $result['trusted_cookie']['expires_at'],
                        'path' => '/',
                        'secure' => $isHttps,
                        'httponly' => true,
                        'samesite' => 'Lax',
                    ]);
                }

                header('Location: index.php');
                exit;
            }

            $error = $result['message'] ?? 'Código inválido.';
        }
    }
}

$maskedEmail = AuthService::maskEmail((string) $pendingUser['email']);
$cooldownRemaining = $twoFactor->secondsUntilResend((int) $pendingUser['id'], 'login');
$latestDevMail = null;
if ($mailer->isLogDriver()) {
    $mails = $mailer->listLocalEmails(1);
    $latestDevMail = $mails[0] ?? null;
}
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verificação em 2 Etapas &bull; <?= e($config['app']['name']) ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<div class="auth-wrapper">
    <div class="card">
        <span class="brand-badge">Etapa 2 de 2</span>
        <h1>Verifique seu e-mail</h1>
        <p class="subtitle">
            Enviamos um código de <strong><?= $twoFactor->getDigits() ?> dígitos</strong> para
            <strong><?= e($maskedEmail) ?></strong>. Ele expira em <?= $twoFactor->getTtlMinutes() ?> minutos.
        </p>

        <?php if ($error !== null): ?>
            <div class="alert alert-error"><?= e($error) ?></div>
        <?php endif; ?>

        <?php if ($success !== null): ?>
            <div class="alert alert-success"><?= e($success) ?></div>
        <?php endif; ?>

        <?php if ($mailer->isLogDriver()): ?>
            <div class="alert alert-info">
                <strong>Modo Desenvolvimento:</strong> Como <code>MAIL_DRIVER=log</code> está ativo, veja o e-mail gerado na
                <a href="dev-mailbox.php" target="_blank" class="text-link">Caixa de E-mail Local</a>.
                <?php if ($latestDevMail && ($latestDevMail['to_email'] ?? '') === $pendingUser['email'] && !empty($latestDevMail['otp_preview'])): ?>
                    <br>Último código emitido: <code><?= e($latestDevMail['otp_preview']) ?></code>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <form method="post" action="verify-2fa.php">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="verify">

            <div class="form-group">
                <label for="code">Código de verificação</label>
                <input
                    type="text"
                    id="code"
                    name="code"
                    class="otp-input"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    pattern="[0-9]*"
                    maxlength="<?= $twoFactor->getDigits() ?>"
                    placeholder="<?= str_repeat('0', $twoFactor->getDigits()) ?>"
                    required
                    autofocus
                >
            </div>

            <label class="checkbox-row">
                <input type="checkbox" name="remember_device" value="1">
                <span>Confiar neste navegador por <?= $twoFactor->getTrustedDeviceDays() ?> dias</span>
            </label>

            <button type="submit" class="btn btn-primary">Confirmar e entrar</button>
        </form>

        <div style="margin-top: 12px; display: flex; gap: 10px;">
            <form method="post" action="verify-2fa.php" style="flex: 1;">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="resend">
                <button type="submit" id="resend-btn" class="btn btn-outline" <?= $cooldownRemaining > 0 ? 'disabled' : '' ?>>
                    <?= $cooldownRemaining > 0 ? "Reenviar ({$cooldownRemaining}s)" : 'Reenviar código' ?>
                </button>
            </form>

            <form method="post" action="verify-2fa.php">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="cancel">
                <button type="submit" class="btn btn-outline">Trocar conta</button>
            </form>
        </div>
    </div>
</div>

<script>
(() => {
    const codeInput = document.getElementById('code');
    if (codeInput) {
        codeInput.addEventListener('input', () => {
            codeInput.value = codeInput.value.replace(/\D+/g, '');
        });
    }

    const resendBtn = document.getElementById('resend-btn');
    let remaining = <?= (int) $cooldownRemaining ?>;
    if (resendBtn && remaining > 0) {
        const timer = setInterval(() => {
            remaining -= 1;
            if (remaining <= 0) {
                clearInterval(timer);
                resendBtn.disabled = false;
                resendBtn.textContent = 'Reenviar código';
            } else {
                resendBtn.textContent = `Reenviar (${remaining}s)`;
            }
        }, 1000);
    }
})();
</script>
</body>
</html>
