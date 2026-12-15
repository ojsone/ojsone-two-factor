<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Security;

/**
 * One-time backup codes: ten codes of eight characters (40 bits each) in the
 * form "K7QM-2XPA". The alphabet leaves out 0/O, 1/I/L and U, which are easy
 * to confuse when read from paper.
 *
 * They are stored with password_hash(), like passwords, so they do not depend
 * on the encryption key and survive a key change.
 */
final class BackupCodes
{
    public const COUNT = 10;
    private const ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
    private const LENGTH = 8;

    /** @return string[] */
    public static function generate(int $count = self::COUNT): array
    {
        $codes = [];
        while (count($codes) < $count) {
            $code = '';
            for ($i = 0; $i < self::LENGTH; $i++) {
                $code .= self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
            }
            $codes[$code] = substr($code, 0, 4) . '-' . substr($code, 4);
        }
        return array_values($codes);
    }

    /** Upper case without spaces or hyphens; null when it cannot be a backup code. */
    public static function normalize(string $input): ?string
    {
        $code = strtoupper(preg_replace('/[\s-]+/', '', $input));
        if (strlen($code) !== self::LENGTH) {
            return null;
        }
        return strspn($code, self::ALPHABET) === self::LENGTH ? $code : null;
    }

    /** @return string[] hashes, in the same order */
    public static function hashAll(array $codes): array
    {
        return array_map(static fn(string $code) => password_hash((string) self::normalize($code), PASSWORD_DEFAULT), $codes);
    }

    /**
     * Index of the stored hash that matches $input, or null. Checks every
     * hash so the time taken does not depend on the position.
     */
    public static function match(Crypto $crypto, array $hashes, string $input): ?int
    {
        $code = self::normalize($input);
        if ($code === null) {
            return null;
        }
        $found = null;
        foreach (array_values($hashes) as $index => $hash) {
            $hash = (string) $hash;
            $matches = $hash !== '' && $hash[0] === '$'
                ? password_verify($code, $hash)
                : $crypto->legacyHashMatches('backup', $code, $hash);
            if ($matches && $found === null) {
                $found = $index;
            }
        }
        return $found;
    }
}
