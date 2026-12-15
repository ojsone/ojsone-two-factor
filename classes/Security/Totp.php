<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor\classes\Security;

/**
 * Time-based one-time passwords (RFC 6238) with the parameters every
 * authenticator app supports: HMAC-SHA1, 6 digits and 30-second steps.
 */
final class Totp
{
    public const DIGITS = 6;
    public const PERIOD = 30;
    /** Steps accepted on each side of the current one, to absorb clock drift. */
    public const WINDOW = 1;

    private const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** A new random secret: 20 bytes (160 bits, as RFC 4226 recommends), Base32-encoded. */
    public static function generateSecret(): string
    {
        return self::base32Encode(random_bytes(20));
    }

    public static function step(?int $time = null): int
    {
        return intdiv($time ?? time(), self::PERIOD);
    }

    public static function code(string $secret, int $step, int $digits = self::DIGITS): string
    {
        $key = self::base32Decode($secret);
        $counter = pack('N2', ($step >> 32) & 0xFFFFFFFF, $step & 0xFFFFFFFF);
        $hash = hash_hmac('sha1', $counter, $key, true);
        $offset = ord($hash[19]) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | (ord($hash[$offset + 1]) << 16)
            | (ord($hash[$offset + 2]) << 8)
            | ord($hash[$offset + 3]);
        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    /**
     * The step that matches $code, or null. A step equal to or older than
     * $lastStep is rejected, so a code that was already accepted cannot be
     * used again.
     */
    public static function verify(string $secret, string $code, int $lastStep = 0, ?int $time = null): ?int
    {
        $code = preg_replace('/\s+/', '', $code);
        if (!preg_match('/^\d{' . self::DIGITS . '}$/', $code)) {
            return null;
        }
        $current = self::step($time);
        $matched = null;
        // Check every step of the window, without stopping early, so the time
        // taken does not reveal which step matched.
        for ($offset = -self::WINDOW; $offset <= self::WINDOW; $offset++) {
            $step = $current + $offset;
            if (hash_equals(self::code($secret, $step), $code) && $step > $lastStep && $matched === null) {
                $matched = $step;
            }
        }
        return $matched;
    }

    /** The otpauth:// address that authenticator apps read from the QR code. */
    public static function provisioningUri(string $secret, string $issuer, string $account): string
    {
        $issuer = trim(str_replace(':', ' ', $issuer)) ?: 'OJS';
        $account = trim(str_replace(':', ' ', $account));
        return 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($account)
            . '?secret=' . $secret
            . '&issuer=' . rawurlencode($issuer)
            . '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
    }

    /** The secret in groups of four, easier to type by hand. */
    public static function formatSecret(string $secret): string
    {
        return trim(chunk_split($secret, 4, ' '));
    }

    public static function base32Encode(string $data): string
    {
        $bits = '';
        foreach (str_split($data) as $char) {
            $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
        }
        $output = '';
        foreach (str_split($bits, 5) as $chunk) {
            $output .= self::BASE32[bindec(str_pad($chunk, 5, '0'))];
        }
        return $output;
    }

    public static function base32Decode(string $data): string
    {
        $data = strtoupper(preg_replace('/[\s=-]+/', '', $data));
        $bits = '';
        foreach (str_split($data) as $char) {
            $value = strpos(self::BASE32, $char);
            if ($value === false) {
                throw new \InvalidArgumentException('Invalid Base32 character.');
            }
            $bits .= str_pad(decbin($value), 5, '0', STR_PAD_LEFT);
        }
        $output = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $output .= chr(bindec($byte));
            }
        }
        return $output;
    }
}
