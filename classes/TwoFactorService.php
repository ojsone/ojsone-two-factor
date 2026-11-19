<?php

namespace APP\plugins\generic\ojsoneTwoFactor\classes;

use APP\plugins\generic\ojsoneTwoFactor\classes\Security\BackupCodes;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Crypto;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Totp;
use Illuminate\Support\Facades\DB;

/**
 * Everything the plugin stores about a user's two-step verification: the
 * encrypted secret, the backup codes, failed attempts, trusted browsers and
 * the activity log.
 */
class TwoFactorService
{
    public const MAX_ATTEMPTS = 5;
    public const LOCK_MINUTES = 15;
    public const LOW_BACKUP_CODES = 3;
    public const MAX_TRUSTED_DAYS = 90;

    public const EVENTS = [
        'enabled', 'replaced', 'disabled', 'reset', 'backup_used', 'codes_regenerated',
        'locked', 'browser_trusted', 'browser_revoked', 'browsers_revoked',
    ];

    private Crypto $crypto;
    /** @var int[] */
    private array $requiredRoles;
    private int $trustedDays;

    public function __construct(Crypto $crypto, array $requiredRoles, int $trustedDays)
    {
        $this->crypto = $crypto;
        $this->requiredRoles = array_values(array_unique(array_map('intval', $requiredRoles)));
        $this->trustedDays = max(0, min(self::MAX_TRUSTED_DAYS, $trustedDays));
    }

    public function crypto(): Crypto
    {
        return $this->crypto;
    }

    public function requiredRoles(): array
    {
        return $this->requiredRoles;
    }

    public function trustedDays(): int
    {
        return $this->trustedDays;
    }

    /** Whether the user holds, in any journal or the site, a role that must use the verification. */
    public function isRequired(int $userId): bool
    {
        if (!$this->requiredRoles) {
            return false;
        }
        return DB::table('user_user_groups as uug')
            ->join('user_groups as ug', 'ug.user_group_id', '=', 'uug.user_group_id')
            ->where('uug.user_id', $userId)
            ->whereIn('ug.role_id', $this->requiredRoles)
            ->exists();
    }

    public function account(int $userId): ?array
    {
        $row = DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->first();
        if (!$row) {
            return null;
        }
        $row = (array) $row;
        $codes = json_decode((string) $row['backup_codes'], true);
        $row['backup_codes'] = is_array($codes) ? array_values($codes) : [];
        return $row;
    }

    public function isEnrolled(int $userId): bool
    {
        return DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->exists();
    }

    /**
     * Store a confirmed secret and new backup codes. Replaces any previous
     * configuration and forgets the browsers trusted with it.
     *
     * @return string[]|null the backup codes to show once, or null if $code is wrong
     */
    public function enroll(int $userId, string $secret, string $code, string $ip = ''): ?array
    {
        $step = Totp::verify($secret, $code);
        if ($step === null) {
            return null;
        }
        $replacing = $this->isEnrolled($userId);
        $codes = BackupCodes::generate();
        $now = self::now();
        DB::transaction(function () use ($userId, $secret, $step, $codes, $now) {
            DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->delete();
            DB::table('ojsone_2fa_accounts')->insert([
                'user_id' => $userId,
                'secret_encrypted' => $this->crypto->encrypt($secret),
                'last_step' => $step,
                'backup_codes' => json_encode(BackupCodes::hashAll($codes)),
                'backup_generated_at' => $now,
                'failed_attempts' => 0,
                'locked_until' => null,
                'confirmed_at' => $now,
                'last_verified_at' => $now,
            ]);
            DB::table('ojsone_2fa_trusted_browsers')->where('user_id', $userId)->delete();
        });
        $this->log($userId, $replacing ? 'replaced' : 'enabled', $userId, $ip);
        return $codes;
    }

    /**
     * Check a code from the app or a backup code.
     *
     * @return array{ok: bool, method?: string, remaining?: int, error?: string, lockedUntil?: int, attemptsLeft?: int}
     */
    public function verify(int $userId, string $input, string $ip = ''): array
    {
        $account = $this->account($userId);
        if (!$account) {
            return ['ok' => false, 'error' => 'not_enrolled'];
        }
        $lockedUntil = $account['locked_until'] ? strtotime((string) $account['locked_until']) : 0;
        if ($lockedUntil > time()) {
            return ['ok' => false, 'error' => 'locked', 'lockedUntil' => $lockedUntil];
        }
        $secret = $this->crypto->decrypt((string) $account['secret_encrypted']);
        if ($secret === null) {
            return ['ok' => false, 'error' => 'unreadable'];
        }
        if ($this->crypto->usedLegacyKey()) {
            // Encrypted with an earlier key: store it again with the current one.
            DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->update(['secret_encrypted' => $this->crypto->encrypt($secret)]);
        }

        $input = trim($input);
        $digits = preg_replace('/\s+/', '', $input);
        if (preg_match('/^\d{' . Totp::DIGITS . '}$/', $digits)) {
            $step = Totp::verify($secret, $digits, (int) $account['last_step']);
            // The condition on last_step makes the update the point of no
            // return: of two simultaneous requests with the same code, only
            // one changes the row.
            if ($step !== null && DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->where('last_step', '<', $step)->update([
                'last_step' => $step, 'failed_attempts' => 0, 'locked_until' => null, 'last_verified_at' => self::now(),
            ])) {
                return ['ok' => true, 'method' => 'totp', 'remaining' => count($account['backup_codes'])];
            }
        } else {
            $index = BackupCodes::match($this->crypto, $account['backup_codes'], $input);
            if ($index !== null) {
                $codes = $account['backup_codes'];
                array_splice($codes, $index, 1);
                $used = DB::table('ojsone_2fa_accounts')
                    ->where('user_id', $userId)
                    ->where('backup_codes', json_encode($account['backup_codes']))
                    ->update([
                        'backup_codes' => json_encode(array_values($codes)), 'failed_attempts' => 0, 'locked_until' => null, 'last_verified_at' => self::now(),
                    ]);
                if ($used) {
                    $this->log($userId, 'backup_used', $userId, $ip);
                    return ['ok' => true, 'method' => 'backup', 'remaining' => count($codes)];
                }
            }
        }

        $failed = (int) $account['failed_attempts'] + 1;
        if ($failed >= self::MAX_ATTEMPTS) {
            $until = time() + self::LOCK_MINUTES * 60;
            DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->update(['failed_attempts' => 0, 'locked_until' => self::now($until)]);
            $this->log($userId, 'locked', null, $ip);
            return ['ok' => false, 'error' => 'locked', 'lockedUntil' => $until];
        }
        DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->update(['failed_attempts' => $failed]);
        return ['ok' => false, 'error' => 'invalid', 'attemptsLeft' => self::MAX_ATTEMPTS - $failed];
    }

    /** @return string[] the new codes, to show once */
    public function regenerateBackupCodes(int $userId, string $ip = ''): array
    {
        $codes = BackupCodes::generate();
        DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->update([
            'backup_codes' => json_encode(BackupCodes::hashAll($codes)),
            'backup_generated_at' => self::now(),
        ]);
        $this->log($userId, 'codes_regenerated', $userId, $ip);
        return $codes;
    }

    /**
     * Remove the configuration. $event is 'disabled' when the user does it and
     * 'reset' when an administrator does; a reset also closes the user's open
     * sessions, in case the phone was lost or stolen.
     */
    public function remove(int $userId, ?int $actorId, string $event, string $ip = '', ?string $keepSessionId = null): void
    {
        DB::transaction(function () use ($userId, $event, $keepSessionId) {
            DB::table('ojsone_2fa_accounts')->where('user_id', $userId)->delete();
            DB::table('ojsone_2fa_trusted_browsers')->where('user_id', $userId)->delete();
            if ($event === 'reset') {
                $sessions = DB::table('sessions')->where('user_id', $userId);
                if ($keepSessionId !== null) {
                    $sessions->where('session_id', '!=', $keepSessionId);
                }
                $sessions->delete();
            }
        });
        $this->log($userId, $event, $actorId, $ip);
    }

    /** @return string the cookie value (browser id and random token) */
    public function trustBrowser(int $userId, string $label, string $ip = ''): string
    {
        $token = bin2hex(random_bytes(32));
        $id = DB::table('ojsone_2fa_trusted_browsers')->insertGetId([
            'user_id' => $userId,
            'token_hash' => hash('sha256', $token),
            'label' => mb_substr($label, 0, 255),
            'created_at' => self::now(),
            'expires_at' => self::now(time() + $this->trustedDays * 86400),
        ]);
        $this->log($userId, 'browser_trusted', $userId, $ip);
        return $id . '.' . $token;
    }

    public function isTrustedBrowser(int $userId, string $cookie): bool
    {
        if ($this->trustedDays === 0 || !preg_match('/^(\d+)\.([a-f0-9]{64})$/', $cookie, $parts)) {
            return false;
        }
        $row = DB::table('ojsone_2fa_trusted_browsers')
            ->where('browser_id', (int) $parts[1])
            ->where('user_id', $userId)
            ->where('expires_at', '>', self::now())
            ->first();
        if (!$row || !(hash_equals((string) $row->token_hash, hash('sha256', $parts[2])) || $this->crypto->legacyHashMatches('browser', $parts[2], (string) $row->token_hash))) {
            return false;
        }
        // A browser trusted for longer than the current setting allows is no longer trusted.
        if (strtotime((string) $row->created_at) + $this->trustedDays * 86400 < time()) {
            return false;
        }
        DB::table('ojsone_2fa_trusted_browsers')->where('browser_id', (int) $row->browser_id)->update(['last_used_at' => self::now()]);
        return true;
    }

    public function trustedBrowsers(int $userId): array
    {
        return DB::table('ojsone_2fa_trusted_browsers')
            ->where('user_id', $userId)
            ->where('expires_at', '>', self::now())
            ->orderByDesc('created_at')
            ->get()
            ->map(fn($row) => (array) $row)
            ->all();
    }

    public function revokeBrowser(int $userId, int $browserId, string $ip = ''): bool
    {
        $deleted = DB::table('ojsone_2fa_trusted_browsers')->where('user_id', $userId)->where('browser_id', $browserId)->delete();
        if ($deleted) {
            $this->log($userId, 'browser_revoked', $userId, $ip);
        }
        return $deleted > 0;
    }

    public function revokeAllBrowsers(int $userId, string $ip = ''): int
    {
        $deleted = DB::table('ojsone_2fa_trusted_browsers')->where('user_id', $userId)->delete();
        if ($deleted) {
            $this->log($userId, 'browsers_revoked', $userId, $ip);
        }
        return $deleted;
    }

    public function log(int $userId, string $event, ?int $actorId, string $ip = ''): void
    {
        DB::table('ojsone_2fa_events')->insert([
            'user_id' => $userId,
            'actor_id' => $actorId,
            'event' => $event,
            'ip_address' => mb_substr($ip, 0, 45),
            'created_at' => self::now(),
        ]);
    }

    public function events(int $userId, int $limit = 10): array
    {
        return DB::table('ojsone_2fa_events')
            ->where('user_id', $userId)
            ->orderByDesc('created_at')
            ->orderByDesc('event_id')
            ->limit($limit)
            ->get()
            ->map(fn($row) => (array) $row)
            ->all();
    }

    /** Counts for the administration page. */
    public function summary(): array
    {
        $required = $this->requiredUsersQuery();
        $requiredCount = $required ? (clone $required)->count() : 0;
        $requiredEnrolled = $required
            ? (clone $required)->whereIn('u.user_id', DB::table('ojsone_2fa_accounts')->select('user_id'))->count()
            : 0;
        return [
            'enrolled' => DB::table('ojsone_2fa_accounts')->count(),
            'required' => $requiredCount,
            'requiredEnrolled' => $requiredEnrolled,
            'requiredPending' => $requiredCount - $requiredEnrolled,
        ];
    }

    /** Users who must use the verification and have not configured it yet. */
    public function pendingUsers(int $limit = 50): array
    {
        $required = $this->requiredUsersQuery();
        if (!$required) {
            return [];
        }
        return $required
            ->whereNotIn('u.user_id', DB::table('ojsone_2fa_accounts')->select('user_id'))
            ->orderBy('u.username')
            ->limit($limit)
            ->get(['u.user_id', 'u.username', 'u.email', 'u.date_last_login'])
            ->map(fn($row) => (array) $row)
            ->all();
    }

    private function requiredUsersQuery()
    {
        if (!$this->requiredRoles) {
            return null;
        }
        return DB::table('users as u')
            ->where('u.disabled', 0)
            ->whereIn('u.user_id', DB::table('user_user_groups as uug')
                ->join('user_groups as ug', 'ug.user_group_id', '=', 'uug.user_group_id')
                ->whereIn('ug.role_id', $this->requiredRoles)
                ->select('uug.user_id'));
    }

    public static function now(?int $time = null): string
    {
        return date('Y-m-d H:i:s', $time ?? time());
    }
}
