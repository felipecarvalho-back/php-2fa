<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/bootstrap.php';

use App\Security\Csrf;

if (!$mailer->isLogDriver() && ($config['app']['env'] ?? 'production') !== 'local') {
    http_response_code(403);
    exit('Caixa de e-mail local desabilitada fora do modo de desenvolvimento.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && Csrf::verify($_POST['_csrf'] ?? null)) {
    if (($_POST['action'] ?? '') === 'clear') {
        $mailer->clearLocalEmails();
        header('Location: dev-mailbox.php');
        exit;
    }
}

$emails = $mailer->listLocalEmails(20);
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Caixa de E-mail Local (Dev) &bull; <?= e($config['app']['name']) ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<div class="container">
    <div class="topbar">
        <div>
            <span class="brand-badge">Ambiente Local &bull; MAIL_DRIVER=log</span>
            <h1>Caixa de E-mail de Desenvolvimento</h1>
            <span class="muted">Visualize os códigos OTP enviados sem precisar configurar um servidor SMTP.</span>
        </div>

        <div style="display:flex;gap:10px;">
            <a href="dev-mailbox.php" class="btn btn-outline btn-sm">Atualizar</a>
            <?php if (!empty($emails)): ?>
                <form method="post" action="dev-mailbox.php" style="margin:0;">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="action" value="clear">
                    <button type="submit" class="btn btn-outline btn-sm">Limpar tudo</button>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <?php if (empty($emails)): ?>
        <div class="card card-wide">
            <p class="muted" style="margin:0;">
                Nenhum e-mail enviado ainda. Faça login em <a href="login.php" class="text-link">login.php</a> para disparar um código OTP.
            </p>
        </div>
    <?php else: ?>
        <?php foreach ($emails as $mail): ?>
            <div class="card card-wide">
                <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
                    <div>
                        <strong>Para:</strong> <?= e($mail['to_name'] ?? '') ?> &lt;<?= e($mail['to_email'] ?? '') ?>&gt;<br>
                        <strong>Assunto:</strong> <?= e($mail['subject'] ?? '') ?>
                    </div>
                    <div style="text-align:right;">
                        <span class="muted"><?= date('d/m/Y H:i:s', (int) ($mail['sent_at'] ?? time())) ?></span>
                        <?php if (!empty($mail['otp_preview'])): ?>
                            <div style="margin-top:4px;">
                                <span class="status-pill status-on">OTP: <?= e($mail['otp_preview']) ?></span>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
                <details>
                    <summary class="text-link" style="cursor:pointer;font-size:13px;">Ver prévia do e-mail HTML</summary>
                    <div style="margin-top:12px;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
                        <iframe
                            sandbox=""
                            style="width:100%;height:340px;border:0;background:#f4f6fb;"
                            srcdoc="<?= e($mail['html'] ?? '') ?>"
                        ></iframe>
                    </div>
                </details>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>
</div>
</body>
</html>
