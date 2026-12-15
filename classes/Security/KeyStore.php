<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Security;

use PKP\config\Config;
use PKP\core\Core;

/**
 * Where the encryption key lives. Nobody has to configure it:
 *
 * 1. If config.inc.php has [ojsone2fa] encryption_key, that value is used
 *    (optional, for administrators who prefer to manage it themselves).
 * 2. Otherwise the plugin generates a random key the first time it needs one
 *    and stores it in OJS's files directory (files_dir), which OJS already
 *    needs writable for submissions and which must be outside the web root:
 *    {files_dir}/ojsone2fa/encryption.key
 * 3. Only if that directory cannot be written, the key is derived from the
 *    site's salt and api_key_secret, and the administration page says so.
 *
 * A copy of the database alone therefore does not reveal the secrets. The
 * files directory has to be in the backups: without the key file every user
 * has to set up the verification again.
 */
final class KeyStore
{
    public const DIRECTORY = 'ojsone2fa';
    public const FILE = 'encryption.key';
    private const DEFAULT_SALT = 'YouMustSetASecretKeyHere!!';

    private static ?Crypto $crypto = null;
    private static ?string $source = null;

    public static function crypto(): Crypto
    {
        if (self::$crypto !== null) {
            return self::$crypto;
        }
        $derived = self::derivedMaterial();
        $configured = (string) Config::getVar('ojsone2fa', 'encryption_key', '');
        $fileKey = self::readOrCreateFileKey();

        if ($configured !== '') {
            self::$source = 'config';
            $material = 'dedicated|' . $configured;
            $legacy = [$fileKey !== null ? 'file|' . $fileKey : '', $derived];
        } elseif ($fileKey !== null) {
            self::$source = 'file';
            $material = 'file|' . $fileKey;
            $legacy = [$derived];
        } else {
            self::$source = 'derived';
            $material = $derived;
            $legacy = [];
        }
        return self::$crypto = new Crypto($material, $legacy);
    }

    /** 'config', 'file' or 'derived' (see the class comment). */
    public static function source(): string
    {
        self::crypto();
        return (string) self::$source;
    }

    /** Whether the derived key is also weak: the salt OJS ships with and no API secret. */
    public static function derivedIsWeak(): bool
    {
        $salt = (string) Config::getVar('security', 'salt', '');
        return ($salt === '' || $salt === self::DEFAULT_SALT) && strlen((string) Config::getVar('security', 'api_key_secret', '')) < 16;
    }

    public static function filePath(): ?string
    {
        $filesDir = rtrim((string) Config::getVar('files', 'files_dir', ''), '/');
        return $filesDir === '' ? null : $filesDir . '/' . self::DIRECTORY . '/' . self::FILE;
    }

    /** True when files_dir is inside the OJS folder, where the web server could serve it. */
    public static function filesDirInsideWebRoot(): bool
    {
        $filesDir = realpath((string) Config::getVar('files', 'files_dir', ''));
        $base = realpath(Core::getBaseDir());
        return $filesDir && $base && strncmp($filesDir . '/', $base . '/', strlen($base) + 1) === 0;
    }

    /** Delete the key file and its folder, as part of removing all plugin data. */
    public static function remove(): void
    {
        $path = self::filePath();
        if ($path === null) {
            return;
        }
        $directory = dirname($path);
        foreach ([$path, $directory . '/.htaccess', $directory . '/index.html'] as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        if (is_dir($directory)) {
            @rmdir($directory);
        }
        self::reset();
    }

    /** Forget the cached key; for tests and after remove(). */
    public static function reset(): void
    {
        self::$crypto = null;
        self::$source = null;
    }

    private static function derivedMaterial(): string
    {
        return 'derived|' . (string) Config::getVar('security', 'salt', '')
            . '|' . (string) Config::getVar('security', 'api_key_secret', '');
    }

    /** The key from the file, creating it if missing; null if the folder cannot be written. */
    private static function readOrCreateFileKey(): ?string
    {
        $path = self::filePath();
        if ($path === null) {
            return null;
        }
        $existing = self::readKey($path);
        if ($existing !== null || PHP_SAPI === 'cli') {
            // Command-line tools never create the key: run as another user
            // (root, for example) they would leave a file the web server
            // cannot read. The first web request creates it.
            return $existing;
        }

        $directory = dirname($path);
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            return null;
        }
        // Deny web access in case files_dir was placed inside the web root.
        if (!is_file($directory . '/.htaccess')) {
            @file_put_contents($directory . '/.htaccess', "Require all denied\nDeny from all\n");
        }
        if (!is_file($directory . '/index.html')) {
            @file_put_contents($directory . '/index.html', '');
        }

        // Create the file exclusively, so two simultaneous requests cannot
        // write different keys: the second one reads the first one's key.
        $handle = @fopen($path, 'x');
        if ($handle === false) {
            for ($attempt = 0; $attempt < 20; $attempt++) {
                $existing = self::readKey($path);
                if ($existing !== null) {
                    return $existing;
                }
                usleep(50000);
            }
            return null;
        }
        $key = bin2hex(random_bytes(32));
        fwrite($handle, $key . "\n");
        fflush($handle);
        fclose($handle);
        @chmod($path, 0600);
        return self::readKey($path) === $key ? $key : null;
    }

    private static function readKey(string $path): ?string
    {
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        $key = trim((string) @file_get_contents($path));
        return preg_match('/^[a-f0-9]{64}$/', $key) ? $key : null;
    }
}
