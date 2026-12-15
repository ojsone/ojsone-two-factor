<?php
// Checks the code verification against SQLite, without an OJS installation:
// RFC 6238 vectors, attempt limit, growing locks, one notice per lock and
// parallel requests. Needs PHP 8 with pdo_sqlite and pcntl.
// Run from the OJS folder: php plugins/generic/ojsoneTwoFactor/tests/lockoutCheck.php plugins/generic/ojsoneTwoFactor .

// Command line only: nothing here should run if the web server can reach this file.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

[$self, $pluginDir, $ojsDir] = $argv;
require $ojsDir . '/lib/pkp/lib/vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;

foreach (['Security/Totp', 'Security/Crypto', 'Security/BackupCodes', 'TwoFactorService', 'Migration/TwoFactorSchemaMigration'] as $f) {
    require $pluginDir . '/classes/' . $f . '.php';
}
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Crypto;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Totp;
use APP\plugins\generic\ojsoneTwoFactor\classes\TwoFactorService;
use APP\plugins\generic\ojsoneTwoFactor\classes\Migration\TwoFactorSchemaMigration;

$dbFile = sys_get_temp_dir() . '/2fa-harness-' . getmypid() . '.sqlite';
@unlink($dbFile);
touch($dbFile);

function boot(string $dbFile): void
{
    $app = new Container();
    Container::setInstance($app);
    $capsule = new Capsule($app);
    $capsule->addConnection(['driver' => 'sqlite', 'database' => $dbFile, 'busy_timeout' => 10000]);
    $capsule->setAsGlobal();
    $app->instance('db', $capsule->getDatabaseManager());
    $app->instance('db.schema', $capsule->getConnection()->getSchemaBuilder());
    Facade::clearResolvedInstances();
    Facade::setFacadeApplication($app);
}

boot($dbFile);
DB::statement('PRAGMA journal_mode=WAL');
Illuminate\Support\Facades\Schema::create('users', fn($t) => $t->bigIncrements('user_id'));
(new TwoFactorSchemaMigration())->up();
DB::table('users')->insert(['user_id' => 1]);

$fails = 0;
function check(string $label, bool $ok): void
{
    global $fails;
    echo ($ok ? 'OK   ' : 'FAIL ') . $label . "\n";
    $fails += $ok ? 0 : 1;
}

// RFC 6238 test vectors (SHA-1, 8 digits, secret "12345678901234567890")
$rfc = Totp::base32Encode('12345678901234567890');
foreach ([59 => '94287082', 1111111109 => '07081804', 1111111111 => '14050471', 1234567890 => '89005924', 2000000000 => '69279037', 20000000000 => '65353130'] as $t => $code) {
    check("RFC 6238 t=$t", Totp::code($rfc, Totp::step($t), 8) === $code);
}

$notices = 0;
$service = (new TwoFactorService(new Crypto('harness-key'), [], 30))->onLock(function () use (&$notices) { $notices++; });
$secret = Totp::generateSecret();
check('enroll', is_array($service->enroll(1, $secret, Totp::code($secret, Totp::step()))));
DB::table('ojsone_2fa_accounts')->update(['last_step' => 0, 'last_verified_at' => TwoFactorService::now(time() - 60)]);
$wrong = fn() => str_pad((string) ((int) Totp::code($secret, Totp::step()) + 1) % 1000000, 6, '0', STR_PAD_LEFT);

// Sequential: 4 invalid, 5th locks for 15 minutes
for ($i = 1; $i <= 4; $i++) {
    $r = $service->verify(1, $wrong());
    check("attempt $i invalid, attemptsLeft=" . ($r['attemptsLeft'] ?? '-'), $r['error'] === 'invalid' && $r['attemptsLeft'] === 5 - $i);
}
$r = $service->verify(1, $wrong());
check('one notice for the first lock', $notices === 1);
check('5th attempt locks ~15 min', $r['error'] === 'locked' && abs($r['lockedUntil'] - time() - 900) < 5);
$r = $service->verify(1, Totp::code($secret, Totp::step()));
check('correct code refused while locked', $r['ok'] === false && $r['error'] === 'locked');

// Second lock is 30 minutes, third 60
foreach ([2 => 1800, 3 => 3600] as $n => $seconds) {
    DB::table('ojsone_2fa_accounts')->update(['locked_until' => TwoFactorService::now(time() - 1)]);
    for ($i = 1; $i <= 5; $i++) {
        $r = $service->verify(1, $wrong());
    }
    check("lock #$n lasts {$seconds}s", $r['error'] === 'locked' && abs($r['lockedUntil'] - time() - $seconds) < 5);
}

// Success resets the counter and the escalation
DB::table('ojsone_2fa_accounts')->update(['locked_until' => TwoFactorService::now(time() - 1)]);
$r = $service->verify(1, Totp::code($secret, Totp::step()));
check('correct code accepted after lock expires', $r['ok'] === true);
if (method_exists($service, 'lockMinutes')) check('escalation reset after success', $service->lockMinutes(1, DB::table('ojsone_2fa_accounts')->value('last_verified_at')) === 15);

// Parallel: 30 processes each send one wrong code at the same moment
DB::table('ojsone_2fa_events')->delete();
DB::table('ojsone_2fa_accounts')->update(['failed_attempts' => 0, 'locked_until' => null, 'last_step' => 0]);
$start = microtime(true) + 0.5;
$pids = [];
for ($p = 0; $p < 30; $p++) {
    $pid = pcntl_fork();
    if ($pid === 0) {
        boot($dbFile);
        $svc = (new TwoFactorService(new Crypto('harness-key'), [], 30))->onLock(fn() => file_put_contents($GLOBALS['dbFile'] . '.notices', "x", FILE_APPEND));
        time_sleep_until($start);
        $res = $svc->verify(1, '000000') ;
        exit($res['error'] === 'locked' ? 2 : ($res['error'] === 'invalid' ? 1 : 3));
    }
    $pids[] = $pid;
}
$counts = [1 => 0, 2 => 0, 3 => 0];
foreach ($pids as $pid) {
    pcntl_waitpid($pid, $status);
    $counts[pcntl_wexitstatus($status)] = ($counts[pcntl_wexitstatus($status)] ?? 0) + 1;
}
boot($dbFile);
$locks = DB::table('ojsone_2fa_events')->where('event', 'locked')->count();
echo "parallel: {$counts[1]} codes checked as invalid, {$counts[2]} refused as locked, locks recorded: $locks\n";
check('parallel: at most 5 codes checked before the lock', $counts[1] <= 4 && $counts[1] + $counts[2] === 30);
check('parallel: exactly one lock recorded', $locks === 1);
check('parallel: exactly one notice sent', strlen((string) @file_get_contents($dbFile . '.notices')) === 1);
@unlink($dbFile . '.notices');

@unlink($dbFile);
echo $fails ? "\n$fails FAILED\n" : "\nALL PASSED\n";
exit($fails ? 1 : 0);
