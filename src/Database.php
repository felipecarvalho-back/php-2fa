<?php

declare(strict_types=1);

namespace App;

use PDO;

final class Database
{
    private static ?PDO $pdo = null;

    /**
     * @param array<string, mixed> $dbConfig
     */
    public static function connect(array $dbConfig): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        $driver = $dbConfig['driver'] ?? 'sqlite';

        if ($driver === 'mysql') {
            $m = $dbConfig['mysql'];
            $dsn = sprintf(
                'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
                $m['host'],
                $m['port'],
                $m['dbname']
            );
            $pdo = new PDO($dsn, $m['user'], $m['pass'], [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } else {
            $sqlitePath = (string) $dbConfig['sqlite_path'];
            $dir = dirname($sqlitePath);
            if (!is_dir($dir)) {
                mkdir($dir, 0775, true);
            }

            $pdo = new PDO('sqlite:' . $sqlitePath, null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
            $pdo->exec('PRAGMA foreign_keys = ON;');
            $pdo->exec('PRAGMA journal_mode = WAL;');
            self::migrateSqlite($pdo);
        }

        self::$pdo = $pdo;
        return $pdo;
    }

    public static function resetConnection(): void
    {
        self::$pdo = null;
    }

    private static function migrateSqlite(PDO $pdo): void
    {
        $pdo->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                two_factor_enabled INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS email_otp_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                purpose TEXT NOT NULL DEFAULT 'login',
                code_hash TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                used_at INTEGER DEFAULT NULL,
                ip_address TEXT DEFAULT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_otp_user_purpose
                ON email_otp_codes (user_id, purpose, created_at);

            CREATE TABLE IF NOT EXISTS trusted_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                selector TEXT NOT NULL UNIQUE,
                validator_hash TEXT NOT NULL,
                user_agent TEXT DEFAULT NULL,
                ip_address TEXT DEFAULT NULL,
                last_used_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_trusted_user
                ON trusted_devices (user_id);
        SQL);

        // Cria um usuário de demonstração com 2FA já ativado caso a tabela esteja vazia
        $count = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($count === 0) {
            $stmt = $pdo->prepare(
                'INSERT INTO users (name, email, password_hash, two_factor_enabled, created_at)
                 VALUES (:name, :email, :password_hash, :two_factor_enabled, :created_at)'
            );
            $stmt->execute([
                ':name' => 'Usuário Demo',
                ':email' => 'demo@exemplo.com',
                ':password_hash' => password_hash('12345678', PASSWORD_DEFAULT),
                ':two_factor_enabled' => 1,
                ':created_at' => time(),
            ]);
        }
    }
}
