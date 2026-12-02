<?php

declare(strict_types=1);

namespace App\Mail;

use RuntimeException;

/**
 * Enviador de e-mails em PHP puro.
 * - Modo "log": grava os e-mails em storage/mails/ para testar localmente sem servidor SMTP.
 * - Modo "smtp": conecta via socket nativo com suporte a STARTTLS (587) ou SSL (465) e AUTH LOGIN.
 */
final class Mailer
{
    /**
     * @param array<string, mixed> $mailConfig
     */
    public function __construct(
        private readonly array $mailConfig,
        private readonly string $appName = 'PHP 2FA Base'
    ) {
    }

    public function isLogDriver(): bool
    {
        return ($this->mailConfig['driver'] ?? 'log') === 'log';
    }

    public function sendOtpEmail(
        string $toEmail,
        string $toName,
        string $code,
        int $ttlMinutes,
        string $purpose = 'login'
    ): void {
        $actionTitle = match ($purpose) {
            'enable_2fa' => 'Ativação do 2FA',
            'disable_2fa' => 'Desativação do 2FA',
            default => 'Confirmação de Login',
        };

        $subject = "[{$this->appName}] Seu código de verificação: {$code}";
        $safeName = htmlspecialchars($toName, ENT_QUOTES, 'UTF-8');
        $safeCode = htmlspecialchars($code, ENT_QUOTES, 'UTF-8');
        $safeAction = htmlspecialchars($actionTitle, ENT_QUOTES, 'UTF-8');
        $safeApp = htmlspecialchars($this->appName, ENT_QUOTES, 'UTF-8');

        $htmlBody = <<<HTML
        <!DOCTYPE html>
        <html lang="pt-BR">
        <head><meta charset="UTF-8"></head>
        <body style="margin:0;padding:24px;background:#f4f6fb;font-family:Segoe UI,Arial,sans-serif;color:#1e293b;">
            <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:12px;padding:32px;border:1px solid #e2e8f0;">
                <p style="margin:0 0 8px;font-size:13px;font-weight:600;color:#4f46e5;text-transform:uppercase;letter-spacing:0.05em;">
                    {$safeApp} &bull; {$safeAction}
                </p>
                <h2 style="margin:0 0 16px;font-size:20px;color:#0f172a;">Olá, {$safeName}!</h2>
                <p style="margin:0 0 20px;font-size:15px;line-height:1.5;color:#475569;">
                    Use o código de verificação abaixo para concluir sua autenticação em duas etapas:
                </p>
                <div style="background:#f8fafc;border:2px dashed #cbd5e1;border-radius:10px;padding:18px;text-align:center;margin-bottom:20px;">
                    <span style="font-size:32px;font-weight:700;letter-spacing:8px;color:#0f172a;font-family:Consolas,monospace;">
                        {$safeCode}
                    </span>
                </div>
                <p style="margin:0 0 12px;font-size:13px;color:#64748b;">
                    Este código expira em <strong>{$ttlMinutes} minutos</strong> e só pode ser utilizado uma vez.
                </p>
                <p style="margin:0;font-size:12px;color:#94a3b8;">
                    Se você não solicitou este código, ignore este e-mail e considere alterar sua senha.
                </p>
            </div>
        </body>
        </html>
        HTML;

        $this->send($toEmail, $toName, $subject, $htmlBody, $code);
    }

    public function send(
        string $toEmail,
        string $toName,
        string $subject,
        string $htmlBody,
        ?string $otpPreview = null
    ): void {
        if ($this->isLogDriver()) {
            $this->writeToLocalMailbox($toEmail, $toName, $subject, $htmlBody, $otpPreview);
            return;
        }

        $this->sendViaSmtp($toEmail, $toName, $subject, $htmlBody);
    }

    /**
     * Lista os últimos e-mails salvos localmente (para a tela dev-mailbox.php).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listLocalEmails(int $limit = 15): array
    {
        $dir = (string) ($this->mailConfig['log_dir'] ?? '');
        if ($dir === '' || !is_dir($dir)) {
            return [];
        }

        $files = glob($dir . '/mail_*.json') ?: [];
        rsort($files);
        $files = array_slice($files, 0, $limit);

        $emails = [];
        foreach ($files as $file) {
            $raw = file_get_contents($file);
            if ($raw === false) {
                continue;
            }
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $emails[] = $decoded;
            }
        }

        return $emails;
    }

    public function clearLocalEmails(): void
    {
        $dir = (string) ($this->mailConfig['log_dir'] ?? '');
        if ($dir === '' || !is_dir($dir)) {
            return;
        }

        foreach (glob($dir . '/mail_*.json') ?: [] as $file) {
            @unlink($file);
        }
    }

    private function writeToLocalMailbox(
        string $toEmail,
        string $toName,
        string $subject,
        string $htmlBody,
        ?string $otpPreview
    ): void {
        $dir = (string) $this->mailConfig['log_dir'];
        if (!is_dir($dir)) {
            mkdir($dir, 0775, true);
        }

        $id = date('Ymd_His') . '_' . bin2hex(random_bytes(4));
        $payload = [
            'id' => $id,
            'to_email' => $toEmail,
            'to_name' => $toName,
            'from_email' => $this->mailConfig['from_address'] ?? 'no-reply@localhost.test',
            'subject' => $subject,
            'otp_preview' => $otpPreview,
            'html' => $htmlBody,
            'sent_at' => time(),
        ];

        file_put_contents(
            "{$dir}/mail_{$id}.json",
            json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE)
        );
    }

    private function sendViaSmtp(string $toEmail, string $toName, string $subject, string $htmlBody): void
    {
        $smtp = $this->mailConfig['smtp'] ?? [];
        $host = (string) ($smtp['host'] ?? '');
        $port = (int) ($smtp['port'] ?? 587);
        $encryption = strtolower((string) ($smtp['encryption'] ?? 'tls'));
        $username = (string) ($smtp['username'] ?? '');
        $password = (string) ($smtp['password'] ?? '');
        $timeout = (int) ($smtp['timeout'] ?? 15);

        $fromAddress = (string) ($this->mailConfig['from_address'] ?? $username);
        $fromName = (string) ($this->mailConfig['from_name'] ?? $this->appName);

        $remote = ($encryption === 'ssl' ? "ssl://{$host}:{$port}" : "tcp://{$host}:{$port}");
        $socket = @stream_socket_client($remote, $errno, $errstr, $timeout);

        if (!is_resource($socket)) {
            throw new RuntimeException("Falha ao conectar ao servidor SMTP ({$errno}): {$errstr}");
        }

        stream_set_timeout($socket, $timeout);

        try {
            $this->expectSmtp($socket, [220]);
            $localDomain = gethostname() ?: 'localhost';
            $this->sendSmtpCommand($socket, "EHLO {$localDomain}", [250]);

            if ($encryption === 'tls') {
                $this->sendSmtpCommand($socket, 'STARTTLS', [220]);
                $cryptoOk = stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
                if ($cryptoOk !== true) {
                    throw new RuntimeException('Não foi possível negociar criptografia STARTTLS com o servidor SMTP.');
                }
                $this->sendSmtpCommand($socket, "EHLO {$localDomain}", [250]);
            }

            if ($username !== '') {
                $this->sendSmtpCommand($socket, 'AUTH LOGIN', [334]);
                $this->sendSmtpCommand($socket, base64_encode($username), [334]);
                $this->sendSmtpCommand($socket, base64_encode($password), [235]);
            }

            $this->sendSmtpCommand($socket, "MAIL FROM:<{$fromAddress}>", [250]);
            $this->sendSmtpCommand($socket, "RCPT TO:<{$toEmail}>", [250, 251]);
            $this->sendSmtpCommand($socket, 'DATA', [354]);

            $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
            $encodedFromName = '=?UTF-8?B?' . base64_encode($fromName) . '?=';
            $encodedToName = '=?UTF-8?B?' . base64_encode($toName) . '?=';

            $headers = [
                'Date: ' . date(DATE_RFC2822),
                "From: {$encodedFromName} <{$fromAddress}>",
                "To: {$encodedToName} <{$toEmail}>",
                "Subject: {$encodedSubject}",
                'MIME-Version: 1.0',
                'Content-Type: text/html; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
            ];

            $bodyChunked = chunk_split(base64_encode($htmlBody));
            $message = implode("\r\n", $headers) . "\r\n\r\n" . $bodyChunked . "\r\n.";
            $this->sendSmtpCommand($socket, $message, [250]);
            $this->sendSmtpCommand($socket, 'QUIT', [221]);
        } finally {
            fclose($socket);
        }
    }

    /**
     * @param resource $socket
     * @param array<int, int> $expectedCodes
     */
    private function sendSmtpCommand($socket, string $command, array $expectedCodes): void
    {
        fwrite($socket, $command . "\r\n");
        $this->expectSmtp($socket, $expectedCodes);
    }

    /**
     * @param resource $socket
     * @param array<int, int> $expectedCodes
     */
    private function expectSmtp($socket, array $expectedCodes): void
    {
        $response = '';
        while (($line = fgets($socket, 515)) !== false) {
            $response .= $line;
            if (isset($line[3]) && $line[3] === ' ') {
                break;
            }
        }

        $code = (int) substr($response, 0, 3);
        if (!in_array($code, $expectedCodes, true)) {
            throw new RuntimeException('Resposta inesperada do SMTP: ' . trim($response));
        }
    }
}
