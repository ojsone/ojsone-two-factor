<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

/**
 * Emergency reset of a user's two-step verification, for when nobody who
 * can do it from the website is able to sign in.
 *
 * Run from the OJS folder:
 *   php plugins/generic/ojsoneTwoFactor/tools/resetTwoFactor.php <username or email>
 *   php plugins/generic/ojsoneTwoFactor/tools/resetTwoFactor.php --status <username or email>
 *   php plugins/generic/ojsoneTwoFactor/tools/resetTwoFactor.php --remove-all-data [--yes]
 */

// Command line only: nothing here should run if the web server can reach this file.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__FILE__, 5) . '/tools/bootstrap.php';

use APP\facades\Repo;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Crypto;
use APP\plugins\generic\ojsoneTwoFactor\classes\TwoFactorService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PKP\plugins\PluginRegistry;

class ResetTwoFactorTool extends \PKP\cliTool\CommandLineTool
{
    public function usage()
    {
        echo "OJS One · Two-step verification: emergency reset\n"
            . "Usage:\n"
            . "  {$this->scriptName} <username or email>           reset the user's verification\n"
            . "  {$this->scriptName} --status <username or email>  show the user's status only\n"
            . "  {$this->scriptName} --remove-all-data --yes       delete the plugin's tables and settings\n";
    }

    public function execute()
    {
        if (($this->argv[0] ?? '') === '--remove-all-data') {
            $this->removeAllData(($this->argv[1] ?? '') === '--yes');
            return;
        }
        $statusOnly = ($this->argv[0] ?? '') === '--status';
        $identifier = trim((string) ($statusOnly ? ($this->argv[1] ?? '') : ($this->argv[0] ?? '')));
        if ($identifier === '' || $identifier === '--help' || $identifier === '-h') {
            $this->usage();
            exit(1);
        }
        if (!Schema::hasTable('ojsone_2fa_accounts')) {
            fwrite(STDERR, "The plugin tables do not exist; the plugin is not installed.\n");
            exit(1);
        }
        $user = str_contains($identifier, '@')
            ? Repo::user()->getByEmail($identifier, true)
            : Repo::user()->getByUsername($identifier, true);
        if (!$user) {
            fwrite(STDERR, "No user found for \"{$identifier}\".\n");
            exit(1);
        }

        // Roles are not needed to reset or show the status.
        $service = new TwoFactorService(Crypto::fromConfig(), [], 0);
        $userId = (int) $user->getId();
        $account = $service->account($userId);
        echo 'User: ' . $user->getUsername() . ' (id ' . $userId . ', ' . $user->getEmail() . ")\n";
        if (!$account) {
            echo "Two-step verification is not set up for this user. Nothing to do.\n";
            exit(0);
        }
        echo 'Set up on ' . $account['confirmed_at'] . '; ' . count($account['backup_codes']) . " backup codes left.\n";
        if ($statusOnly) {
            exit(0);
        }
        $service->remove($userId, null, 'reset', 'cli');
        echo "Reset done: key, backup codes and trusted browsers deleted, open sessions closed.\n"
            . "If the user's role requires it, they will set it up again at their next sign-in.\n";
    }

    /** Drop the plugin's tables and settings, before deleting the plugin. */
    private function removeAllData(bool $confirmed): void
    {
        $accounts = Schema::hasTable('ojsone_2fa_accounts') ? DB::table('ojsone_2fa_accounts')->count() : 0;
        if (!$confirmed) {
            echo "This deletes the tables ojsone_2fa_accounts, ojsone_2fa_trusted_browsers and ojsone_2fa_events\n"
                . "and the plugin settings, and turns the plugin off. {$accounts} users will lose their verification.\n"
                . "OJS does not do this when the plugin is deleted from the plugin list.\n"
                . "To proceed, run: {$this->scriptName} --remove-all-data --yes\n";
            exit(1);
        }
        $plugin = PluginRegistry::loadPlugin('generic', 'ojsoneTwoFactor');
        if (!$plugin) {
            fwrite(STDERR, "The plugin could not be loaded.\n");
            exit(1);
        }
        $plugin->removeAllData();
        echo "Done: {$accounts} configurations, the three tables and the settings were deleted; the plugin is off.\n"
            . "You can now delete the plugin from the plugin list or remove its folder.\n";
    }
}

$tool = new ResetTwoFactorTool($argv ?? []);
$tool->execute();
