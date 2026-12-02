# Base de 2FA por E-mail em PHP Puro

Estrutura limpa, segura e sem dependências externas para implementar **Autenticação em Duas Etapas (2FA) via código OTP por E-mail** em PHP 8+.

Inclui um exemplo completo pronto para rodar com **SQLite** (e schema equivalente para **MySQL/MariaDB**), caixa de entrada local para desenvolvimento sem SMTP e cliente **SMTP nativo** (STARTTLS/SSL) para produção.

---

## Como rodar em 10 segundos

No terminal, dentro da pasta do projeto:

```powershell
php -S localhost:8000 -t public
```

Abra no navegador:
- **Login:** `http://localhost:8000/login.php`
- **Caixa de E-mail Local (Dev):** `http://localhost:8000/dev-mailbox.php`

**Credenciais da conta demo criada automaticamente:**
- **E-mail:** `demo@exemplo.com`
- **Senha:** `12345678`

---

## O que já vem implementado (Segurança)

- **Geração segura (CSPRNG):** Códigos numéricos gerados com `random_int()`.
- **Zero códigos em texto puro no banco:** Apenas o hash `HMAC-SHA256` (vinculado ao `user_id` + `purpose` + `APP_SECRET`) é persistido e comparado com `hash_equals()`.
- **Sessão Pré-2FA isolada:** Validar a senha não autentica `$_SESSION['user_id']`; cria apenas um estado temporário `$_SESSION['2fa_pending']` até o OTP ser confirmado.
- **Expiração e Uso Único:** Códigos expiram em 10 minutos (configurável) e são invalidados após o uso ou ao solicitar um novo código.
- **Proteção contra Força Bruta:** Limite de 5 tentativas erradas por código (queima o código ao atingir o limite).
- **Rate Limit e Cooldown de Reenvio:** Cooldown de 60s entre reenvios e teto de envios a cada 15 minutos contra *email bombing*.
- **Dispositivos Confiáveis ("Lembrar navegador por 30 dias"):** Implementado com o padrão *Selector + Hashed Validator* em cookie `HttpOnly` + revogação pelo painel.
- **Ativação segura:** Para ativar o 2FA no painel, o usuário confirma primeiro um código recebido no e-mail (evita bloqueio caso o e-mail esteja incorreto).
- **Proteção CSRF:** Tokens validados em todos os formulários `POST`.

---

## Estrutura de Pastas

```text
├── .env.example              # Variáveis de ambiente de exemplo
├── bootstrap.php             # Autoloader PSR-4 simples, sessão segura e instâncias
├── config/
│   └── config.php            # Configurações de banco, OTP e e-mail
├── database/
│   └── schema.mysql.sql      # Tabelas equivalentes para MySQL / MariaDB
├── src/
│   ├── Database.php          # Conexão PDO (SQLite automático ou MySQL)
│   ├── Auth/
│   │   └── AuthService.php   # Fluxo de login em 2 etapas, ativação/desativação
│   ├── Mail/
│   │   └── Mailer.php        # Modo 'log' (dev) e cliente SMTP nativo (TLS/SSL)
│   └── Security/
│       ├── Csrf.php          # Proteção CSRF
│       └── EmailTwoFactor.php# Núcleo reutilizável do OTP e dispositivos confiáveis
├── public/                   # Telas de exemplo (login, verify-2fa, painel, dev-mailbox)
└── tests/
    └── run.php               # Suíte de testes automatizados
```

---

## Como usar com E-mail Real (SMTP) ou MySQL

1. Copie `.env.example` para `.env`.
2. Para enviar e-mails reais via SMTP (Gmail c/ Senha de App, Brevo, Amazon SES, Hostinger, etc.), altere:
   ```env
   MAIL_DRIVER="smtp"
   SMTP_HOST="smtp.gmail.com"
   SMTP_PORT="587"
   SMTP_ENCRYPTION="tls"
   SMTP_USERNAME="seu-email@gmail.com"
   SMTP_PASSWORD="sua-senha-de-app"
   ```
3. Para usar **MySQL** em vez de SQLite, importe `database/schema.mysql.sql` e configure `DB_DRIVER="mysql"` no `.env`.

---

## Como integrar só a classe `EmailTwoFactor` no seu sistema atual

Se você já tem seu próprio login e biblioteca de e-mail (como PHPMailer ou Symfony Mailer), basta copiar `src/Security/EmailTwoFactor.php` e a tabela `email_otp_codes`:

```php
$twoFactor = new \App\Security\EmailTwoFactor($pdo, $suaChaveSecreta);

// 1. Ao validar e-mail + senha do usuário:
$issued = $twoFactor->issueCode($userId, 'login', $_SERVER['REMOTE_ADDR'] ?? null);
seuEnvioDeEmail($emailDoUsuario, "Seu código é: {$issued['code']}");

// 2. Na tela de confirmação do código:
$result = $twoFactor->verifyCode($userId, $_POST['code'], 'login');
if ($result['ok']) {
    // Autentica o usuário na sessão!
} else {
    echo $result['message'];
}
```

---

## Rodando os testes

```powershell
php tests/run.php
```
