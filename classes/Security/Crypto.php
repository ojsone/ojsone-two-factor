<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Security;

/**
 * Encryption of the TOTP secrets. Where the key comes from is decided by
 * KeyStore; this class only encrypts and decrypts.
 *
 * Besides the current key it can hold earlier keys, used only to read values
 * encrypted before the key changed. After such a read, usedLegacyKey() tells
 * the caller to store the value again with the current key.
 */
final class Crypto
{
    private const PREFIX = 'v1.';

    private string $key;
    /** @var string[] */
    private array $legacyKeys = [];
    private bool $usedLegacy = false;

    public function __construct(string $material, array $legacyMaterials = [])
    {
        $this->key = self::derive($material);
        foreach ($legacyMaterials as $legacy) {
            if ($legacy !== '' && $legacy !== $material) {
                $this->legacyKeys[] = self::derive($legacy);
            }
        }
    }

    public static function fromConfig(): self
    {
        return KeyStore::crypto();
    }

    private static function derive(string $material): string
    {
        if ($material === '') {
            throw new \InvalidArgumentException('Empty key material.');
        }
        return sodium_crypto_generichash('ojsone-2fa|' . $material, '', SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    public function encrypt(string $plain): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return self::PREFIX . base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, $this->key));
    }

    /** Null when no known key opens the value or it is damaged. */
    public function decrypt(string $encrypted): ?string
    {
        $this->usedLegacy = false;
        if (strncmp($encrypted, self::PREFIX, strlen(self::PREFIX)) !== 0) {
            return null;
        }
        $raw = base64_decode(substr($encrypted, strlen(self::PREFIX)), true);
        if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return null;
        }
        $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plain = sodium_crypto_secretbox_open($cipher, $nonce, $this->key);
        if ($plain !== false) {
            return $plain;
        }
        foreach ($this->legacyKeys as $key) {
            $plain = sodium_crypto_secretbox_open($cipher, $nonce, $key);
            if ($plain !== false) {
                $this->usedLegacy = true;
                return $plain;
            }
        }
        return null;
    }

    /** Whether the last decrypt() needed an earlier key. */
    public function usedLegacyKey(): bool
    {
        return $this->usedLegacy;
    }

    /**
     * Checks a keyed hash written by version 1.0.0 before backup codes and
     * browser tokens stopped depending on the key.
     */
    public function legacyHashMatches(string $purpose, string $value, string $stored): bool
    {
        $match = false;
        foreach (array_merge([$this->key], $this->legacyKeys) as $key) {
            if (hash_equals($stored, hash_hmac('sha256', $purpose . '|' . $value, $key))) {
                $match = true;
            }
        }
        return $match;
    }
}
