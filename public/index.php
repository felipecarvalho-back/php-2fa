<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use App\Auth\AuthService;
use App\Security\Csrf;

$user = $auth->getAuthenticatedUser();
if ($user === null) {
    header('Location: login.php');
    exit;
}

$userId = (int) $user['id'];
$error = null;
$success = null;
$awaitingEnableCode = !empty($_SESSION['awaiting_enable_2fa']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!Csrf::verify($_POST['_csrf'] ?? null)) {
        $error = 'Sessão inválida (CSRF). Atualize a página e tente novamente.';
    } else {
        $action = (string) ($_POST['action'] ?? '');

        try {
            if ($action === 'start_enable_2fa') {
                $auth->startEnableTwoFactor($userId, client_ip());
                $_SESSION['awaiting_enable_2fa'] = true;
                $awaitingEnableCode = true;
                $success = 'Enviamos um código de confirmação para o seu e-mail.';
            } elseif ($action === 'confirm_enable_2fa') {
                $res = $auth->confirmEnableTwoFactor($userId, (string) ($_POST['code'] ?? ''));
                if ($res['ok']) {
                    unset($_SESSION['awaiting_enable_2fa']);
                    $awaitingEnableCode = false;
                    $success = $res['message'];
                    $user = $auth->findUserById($userId) ?? $user;
                } else {
                    $error = $res['message'];
                }
            } elseif ($action === 'disable_2fa') {
                $res = $auth->disableTwoFactor($userId, (string) ($_POST['current_password'] ?? ''));
                if ($res['ok']) {
                    setcookie(AuthService::TRUSTED_COOKIE, '', time() - 3600, '/');
                    $success = $res['message'];
                    $user = $auth->findUserById($userId) ?? $user;
                } else {
                    $error = $res['message'];
                }
            } elseif ($action === 'revoke_devices') {
                $twoFactor->revokeAllTrustedDevices($userId);
                setcookie(AuthService::TRUSTED_COOKIE, '', time() - 3600, '/');
                $success = 'Todos os dispositivos confiáveis foram revogados.';
            }
        } catch (Throwable $e) {
            $error = $e->getMessage();
        }
    }
}

$twoFactorEnabled = (int) $user['two_factor_enabled'] === 1;
$trustedDevices = $twoFactor->listTrustedDevices($userId);
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Painel de Segurança &bull; <?= e($config['app']['name']) ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<div class="container">
    <div class="topbar">
        <div>
            <span class="brand-badge"><?= e($config['app']['name']) ?></span>
            <h1>Olá, <?= e($user['name']) ?>!</h1>
            <span class="muted"><?= e($user['email']) ?></span>
        </div>

        <div style="display:flex;gap:10px;align-items:center;">
            <?php if ($mailer->isLogDriver()): ?>
                <a href="dev-mailbox.php" target="_blank" class="btn btn-outline btn-sm">Caixa de E-mail Local</a>
            <?php endif; ?>

            <form method="post" action="logout.php" style="margin:0;">
                <?= Csrf::field() ?>
                <button type="submit" class="btn btn-outline btn-sm">Sair</button>
            </form>
        </div>
    </div>

    <?php if ($error !== null): ?>
        <div class="alert alert-error"><?= e($error) ?></div>
    <?php endif; ?>

    <?php if ($success !== null): ?>
        <div class="alert alert-success"><?= e($success) ?></div>
    <?php endif; ?>

    <div class="card card-wide">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
            <div>
                <h2 style="margin-bottom:4px;">Autenticação em Duas Etapas (E-mail OTP)</h2>
                <p class="muted" style="margin:0;">
                    Exige um código temporário de <?= $twoFactor->getDigits() ?> dígitos enviado ao seu e-mail a cada novo login.
                </p>
            </div>
            <?php if ($twoFactorEnabled): ?>
                <span class="status-pill status-on">2FA ATIVO</span>
            <?php else: ?>
                <span class="status-pill status-off">2FA DESATIVADO</span>
            <?php endif; ?>
        </div>

        <hr class="divider">

        <?php if ($twoFactorEnabled): ?>
            <form method="post" action="index.php" style="max-width: 380px;">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="disable_2fa">

                <div class="form-group">
                    <label for="current_password">Confirme sua senha atual para desativar o 2FA</label>
                    <input type="password" id="current_password" name="current_password" required placeholder="Sua senha atual">
                </div>

                <button type="submit" class="btn btn-danger btn-sm">Desativar 2FA</button>
            </form>
        <?php else: ?>
            <?php if (!$awaitingEnableCode): ?>
                <p class="muted" style="margin-top:0;">
                    Para garantir que você tem acesso ao e-mail <strong><?= e($user['email']) ?></strong>, enviaremos um código de teste antes de ativar.
                </p>
                <form method="post" action="index.php">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="action" value="start_enable_2fa">
                    <button type="submit" class="btn btn-primary btn-sm">Enviar código para ativar 2FA</button>
                </form>
            <?php else: ?>
                <form method="post" action="index.php" style="max-width: 340px;">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="action" value="confirm_enable_2fa">

                    <div class="form-group">
                        <label for="enable_code">Digite o código enviado para <?= e($user['email']) ?></label>
                        <input type="text" id="enable_code" name="code" inputmode="numeric" maxlength="<?= $twoFactor->getDigits() ?>" required autofocus>
                    </div>

                    <button type="submit" class="btn btn-primary btn-sm">Confirmar e ativar 2FA</button>
                </form>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <div class="card card-wide">
        <h2>Dispositivos Confiáveis (<?= count($trustedDevices) ?>)</h2>
        <p class="muted" style="margin-top:0;">
            Navegadores onde você marcou <em>"Confiar neste navegador por <?= $twoFactor->getTrustedDeviceDays() ?> dias"</em> não pedem código OTP até expirarem.
        </p>

        <?php if (empty($trustedDevices)): ?>
            <p class="muted" style="margin-bottom:0;">Nenhum dispositivo confiável registrado no momento.</p>
        <?php else: ?>
            <ul class="device-list">
                <?php foreach ($trustedDevices as $dev): ?>
                    <li class="device-item">
                        <strong>IP:</strong> <?= e($dev['ip_address'] ?? 'N/D') ?> &bull;
                        <strong>Último uso:</strong> <?= date('d/m/Y H:i', (int) $dev['last_used_at']) ?> &bull;
                        <strong>Expira em:</strong> <?= date('d/m/Y H:i', (int) $dev['expires_at']) ?><br>
                        <span class="muted"><?= e($dev['user_agent'] ?? 'Navegador não identificado') ?></span>
                    </li>
                <?php endforeach; ?>
            </ul>

            <form method="post" action="index.php">
                <?= Csrf::field() ?>
                <input type="hidden" name="action" value="revoke_devices">
                <button type="submit" class="btn btn-outline btn-sm">Revogar todos os dispositivos</button>
            </form>
        <?php endif; ?>
    </div>
</div>
</body>
</html>
