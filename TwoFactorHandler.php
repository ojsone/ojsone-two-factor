<?php

/**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 */

namespace APP\plugins\generic\ojsoneTwoFactor;

use APP\core\Application;
use APP\facades\Repo;
use APP\notification\NotificationManager;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\KeyStore;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\QrCode;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Totp;
use APP\plugins\generic\ojsoneTwoFactor\classes\TwoFactorService;
use APP\template\TemplateManager;
use PKP\core\JSONMessage;
use PKP\notification\PKPNotification;
use PKP\security\authorization\UserRequiredPolicy;
use PKP\security\Role;
use PKP\security\Validation;
use PKP\session\SessionManager;

class TwoFactorHandler extends \APP\handler\Handler
{
    private const SESSION_PENDING_SECRET = 'ojsone2fa.pendingSecret';
    private const SESSION_CODES = 'ojsone2fa.codes';
    private const SESSION_REPLACE = 'ojsone2fa.replace';
    private const SESSION_NOTICE = 'ojsone2fa.notice';

    private OjsoneTwoFactorPlugin $plugin;
    private TwoFactorService $service;

    public function __construct(OjsoneTwoFactorPlugin $plugin)
    {
        parent::__construct();
        $this->plugin = $plugin;
        $this->service = $plugin->service();
    }

    public function authorize($request, &$args, $roleAssignments)
    {
        $this->addPolicy(new UserRequiredPolicy($request));
        $this->markRoleAssignmentsChecked();
        return parent::authorize($request, $args, $roleAssignments);
    }

    public function index($args, $request)
    {
        $this->redirectToNextStep($request);
    }

    // Verification at sign-in

    public function verify($args, $request)
    {
        $user = $request->getUser();
        $session = $request->getSession();
        if ($this->plugin->isSessionVerified($session)) {
            return $this->redirectAfterVerification($request);
        }
        if (!$this->service->isEnrolled((int) $user->getId())) {
            return $request->redirect(null, 'twofactor', 'setup');
        }
        $this->renderVerify($request);
    }

    public function verifyCode($args, $request)
    {
        $this->requirePost($request);
        $user = $request->getUser();
        $session = $request->getSession();
        if ($this->plugin->isSessionVerified($session)) {
            return $this->redirectAfterVerification($request);
        }
        $result = $this->service->verify((int) $user->getId(), (string) $request->getUserVar('code'), (string) $request->getRemoteAddr());
        if (!$result['ok']) {
            return $this->renderVerify($request, $result);
        }

        $this->plugin->markVerified($session, (int) $user->getId());
        if ($request->getUserVar('trustBrowser') && $this->service->trustedDays() > 0) {
            $this->setTrustCookie($request, $this->service->trustBrowser((int) $user->getId(), $this->browserLabel((string) $request->getUserAgent()), (string) $request->getRemoteAddr()));
        }
        if ($result['method'] === 'backup') {
            $key = $result['remaining'] <= TwoFactorService::LOW_BACKUP_CODES
                ? 'plugins.generic.ojsoneTwoFactor.notice.backupUsedLow'
                : 'plugins.generic.ojsoneTwoFactor.notice.backupUsed';
            $this->notify((int) $user->getId(), __($key, ['number' => $result['remaining']]), PKPNotification::NOTIFICATION_TYPE_WARNING);
        }
        $this->redirectAfterVerification($request);
    }

    private function renderVerify($request, array $result = []): void
    {
        $error = '';
        if (($result['error'] ?? '') === 'locked' || (($result['error'] ?? '') === '' && $this->lockedUntil($request))) {
            $until = $result['lockedUntil'] ?? $this->lockedUntil($request);
            $error = __('plugins.generic.ojsoneTwoFactor.error.locked', ['minutes' => max(1, (int) ceil(($until - time()) / 60))]);
        } elseif (($result['error'] ?? '') === 'invalid') {
            $error = __('plugins.generic.ojsoneTwoFactor.error.invalid', ['number' => $result['attemptsLeft']]);
        } elseif (($result['error'] ?? '') === 'unreadable') {
            $error = __('plugins.generic.ojsoneTwoFactor.error.unreadable');
        }
        $this->display($request, 'verify.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.verify.title'),
            'error' => $error,
            'useBackup' => (bool) $request->getUserVar('backup'),
            'trustedDays' => $this->service->trustedDays(),
        ], false);
    }

    private function lockedUntil($request): int
    {
        $account = $this->service->account((int) $request->getUser()->getId());
        $until = $account && $account['locked_until'] ? strtotime((string) $account['locked_until']) : 0;
        return $until > time() ? $until : 0;
    }

    // Configuration

    public function setup($args, $request)
    {
        $user = $request->getUser();
        $session = $request->getSession();
        if ((int) $session->getSessionVar('signedInAs')) {
            return $this->forbidden($request);
        }
        $enrolled = $this->service->isEnrolled((int) $user->getId());
        $replacing = $enrolled && $this->plugin->isSessionVerified($session) && (int) $session->getSessionVar(self::SESSION_REPLACE) === (int) $user->getId();
        if ($enrolled && !$replacing) {
            return $this->redirectToNextStep($request);
        }
        $secret = $this->pendingSecret($request) ?? Totp::generateSecret();
        $session->setSessionVar(self::SESSION_PENDING_SECRET, $this->service->crypto()->encrypt($secret));
        $this->renderSetup($request, $secret, $replacing);
    }

    public function confirmSetup($args, $request)
    {
        $this->requirePost($request);
        $user = $request->getUser();
        $session = $request->getSession();
        if ((int) $session->getSessionVar('signedInAs')) {
            return $this->forbidden($request);
        }
        $enrolled = $this->service->isEnrolled((int) $user->getId());
        $replacing = $enrolled && $this->plugin->isSessionVerified($session) && (int) $session->getSessionVar(self::SESSION_REPLACE) === (int) $user->getId();
        $secret = $this->pendingSecret($request);
        if (($enrolled && !$replacing) || $secret === null) {
            return $request->redirect(null, 'twofactor', 'setup');
        }
        $codes = $this->service->enroll((int) $user->getId(), $secret, (string) $request->getUserVar('code'), (string) $request->getRemoteAddr());
        if ($codes === null) {
            return $this->renderSetup($request, $secret, $replacing, __('plugins.generic.ojsoneTwoFactor.error.setupInvalid'));
        }
        $session->unsetSessionVar(self::SESSION_PENDING_SECRET);
        $session->unsetSessionVar(self::SESSION_REPLACE);
        $session->unsetSessionVar(OjsoneTwoFactorPlugin::SESSION_EXEMPT);
        $this->plugin->markVerified($session, (int) $user->getId());
        $this->clearTrustCookie($request);
        $this->flashCodes($request, $codes, $replacing ? 'replaced' : 'enabled');
        $request->redirect(null, 'twofactor', 'backupCodes');
    }

    private function renderSetup($request, string $secret, bool $replacing, string $error = ''): void
    {
        $user = $request->getUser();
        $issuer = $this->plugin->issuer();
        $account = (string) $user->getUsername();
        $uri = Totp::provisioningUri($secret, $issuer, $account);
        $this->display($request, 'setup.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.setup.title'),
            'qrSvg' => QrCode::svg($uri, 5, 4, __('plugins.generic.ojsoneTwoFactor.setup.qrLabel')),
            'secretFormatted' => Totp::formatSecret($secret),
            'issuer' => $issuer,
            'account' => $account,
            'error' => $error,
            'replacing' => $replacing,
            'required' => $this->service->isRequired((int) $user->getId()),
        ], false);
    }

    private function pendingSecret($request): ?string
    {
        $encrypted = (string) $request->getSession()->getSessionVar(self::SESSION_PENDING_SECRET);
        return $encrypted === '' ? null : $this->service->crypto()->decrypt($encrypted);
    }

    // Backup codes, shown once

    public function backupCodes($args, $request)
    {
        $session = $request->getSession();
        if (!$this->plugin->isSessionVerified($session)) {
            return $this->redirectToNextStep($request);
        }
        $flash = $session->getSessionVar(self::SESSION_CODES);
        $session->unsetSessionVar(self::SESSION_CODES);
        $plain = is_string($flash) ? $this->service->crypto()->decrypt($flash) : null;
        $data = $plain ? json_decode($plain, true) : null;
        if (!is_array($data) || (int) ($data['user'] ?? 0) !== (int) $request->getUser()->getId()) {
            return $request->redirect(null, 'twofactor', 'security');
        }
        $this->display($request, 'backupCodes.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.codes.title'),
            'codes' => $data['codes'],
            'reason' => $data['reason'],
            'continueUrl' => $data['reason'] === 'regenerated'
                ? $request->url(null, 'twofactor', 'security')
                : $this->returnUrl($request, false),
            'fileJson' => json_encode([
                'heading' => $this->plugin->issuer() . ' — ' . $request->getUser()->getUsername(),
                'note' => __('plugins.generic.ojsoneTwoFactor.codes.fileNote', ['date' => date('Y-m-d H:i')]),
            ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE),
        ], false);
    }

    private function flashCodes($request, array $codes, string $reason): void
    {
        $payload = json_encode(['user' => (int) $request->getUser()->getId(), 'codes' => $codes, 'reason' => $reason]);
        $request->getSession()->setSessionVar(self::SESSION_CODES, $this->service->crypto()->encrypt($payload));
    }

    // Self-service page

    public function security($args, $request)
    {
        $session = $request->getSession();
        if (!$this->isSessionVerified($request)) {
            return $this->redirectToNextStep($request);
        }
        $user = $request->getUser();
        $userId = (int) $user->getId();
        $account = $this->service->account($userId);
        $currentBrowser = $this->currentBrowserId($userId);
        $browsers = array_map(function (array $browser) use ($currentBrowser) {
            $browser['current'] = (int) $browser['browser_id'] === $currentBrowser;
            $browser['created'] = self::day($browser['created_at']);
            $browser['used'] = self::day($browser['last_used_at']);
            $browser['expires'] = self::day($browser['expires_at']);
            return $browser;
        }, $account ? $this->service->trustedBrowsers($userId) : []);
        $notice = $session->getSessionVar(self::SESSION_NOTICE);
        $session->unsetSessionVar(self::SESSION_NOTICE);

        $this->display($request, 'security.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.security.title'),
            'enrolled' => (bool) $account,
            'required' => $this->service->isRequired($userId),
            'impersonating' => (bool) (int) $session->getSessionVar('signedInAs'),
            'confirmedAt' => self::day($account['confirmed_at'] ?? null),
            'remainingCodes' => $account ? count($account['backup_codes']) : 0,
            'lowCodes' => $account && count($account['backup_codes']) <= TwoFactorService::LOW_BACKUP_CODES,
            'trustedDays' => $this->service->trustedDays(),
            'browsers' => $browsers,
            'events' => $this->eventRows($account ? $this->service->events($userId, 8) : []),
            'notice' => is_array($notice) ? $notice : null,
            'canAdminister' => $this->canAdminister($request),
        ], true);
    }

    public function securityAction($args, $request)
    {
        $this->requirePost($request);
        $session = $request->getSession();
        $user = $request->getUser();
        $userId = (int) $user->getId();
        if ((int) $session->getSessionVar('signedInAs')) {
            return $this->forbidden($request);
        }
        if (!$this->plugin->isSessionVerified($session)) {
            return $this->redirectToNextStep($request);
        }
        $action = (string) $request->getUserVar('action');
        $ip = (string) $request->getRemoteAddr();

        if ($action === 'revoke') {
            $this->service->revokeBrowser($userId, (int) $request->getUserVar('browserId'), $ip);
            return $this->back($request, 'success', __('plugins.generic.ojsoneTwoFactor.notice.browserRevoked'));
        }
        if ($action === 'revokeAll') {
            $this->service->revokeAllBrowsers($userId, $ip);
            $this->clearTrustCookie($request);
            return $this->back($request, 'success', __('plugins.generic.ojsoneTwoFactor.notice.browsersRevoked'));
        }
        if (!in_array($action, ['regenerate', 'replace', 'disable'], true)) {
            return $this->back($request);
        }
        if ($action === 'disable' && $this->service->isRequired($userId)) {
            return $this->back($request, 'error', __('plugins.generic.ojsoneTwoFactor.error.cannotDisable'));
        }

        // Changing the configuration needs a current code, so that someone who
        // finds an open session cannot take over the account.
        $result = $this->service->verify($userId, (string) $request->getUserVar('code'), $ip);
        if (!$result['ok']) {
            $message = $result['error'] === 'locked'
                ? __('plugins.generic.ojsoneTwoFactor.error.locked', ['minutes' => max(1, (int) ceil(($result['lockedUntil'] - time()) / 60))])
                : __('plugins.generic.ojsoneTwoFactor.error.confirmInvalid');
            return $this->back($request, 'error', $message);
        }

        if ($action === 'regenerate') {
            $this->flashCodes($request, $this->service->regenerateBackupCodes($userId, $ip), 'regenerated');
            return $request->redirect(null, 'twofactor', 'backupCodes');
        }
        if ($action === 'replace') {
            $session->setSessionVar(self::SESSION_REPLACE, $userId);
            $session->unsetSessionVar(self::SESSION_PENDING_SECRET);
            return $request->redirect(null, 'twofactor', 'setup');
        }
        $this->service->remove($userId, $userId, 'disabled', $ip);
        $this->clearTrustCookie($request);
        $session->setSessionVar(OjsoneTwoFactorPlugin::SESSION_EXEMPT, $userId);
        $this->back($request, 'success', __('plugins.generic.ojsoneTwoFactor.notice.disabled'));
    }

    /** Content of the tab added to the user profile. */
    public function profileTab($args, $request)
    {
        $user = $request->getUser();
        $userId = (int) $user->getId();
        $account = $this->service->account($userId);
        $templateManager = TemplateManager::getManager($request);
        $templateManager->assign([
            'enrolled' => (bool) $account,
            'required' => $this->service->isRequired($userId),
            'remainingCodes' => $account ? count($account['backup_codes']) : 0,
            'lowCodes' => $account && count($account['backup_codes']) <= TwoFactorService::LOW_BACKUP_CODES,
            'browserCount' => $account ? count($this->service->trustedBrowsers($userId)) : 0,
            'securityUrl' => $request->url(null, 'twofactor', 'security'),
            'setupUrl' => $request->url(null, 'twofactor', 'setup'),
            'cssUrl' => $this->plugin->assetUrl($request, 'css/twoFactor.css'),
            'brandCredit' => $this->plugin->getTemplateResource('credit.tpl'),
        ]);
        return new JSONMessage(true, $templateManager->fetch($this->plugin->getTemplateResource('profileTab.tpl')));
    }

    // Administration

    public function admin($args, $request)
    {
        if (!$this->isSessionVerified($request)) {
            return $this->redirectToNextStep($request);
        }
        if (!$this->canAdminister($request)) {
            return $this->forbidden($request);
        }
        $siteAdmin = Validation::isSiteAdmin();
        $context = $request->getContext();
        $query = trim((string) $request->getUserVar('q'));
        $results = [];
        if ($query !== '') {
            $collector = Repo::user()->getCollector()->searchPhrase($query)->limit(25);
            if (!$siteAdmin) {
                $collector->filterByContextIds([(int) $context->getId()]);
            }
            foreach ($collector->getMany() as $user) {
                $userId = (int) $user->getId();
                $account = $this->service->account($userId);
                $results[] = [
                    'id' => $userId,
                    'username' => $user->getUsername(),
                    'name' => $user->getFullName(),
                    'email' => $user->getEmail(),
                    'enrolled' => (bool) $account,
                    'required' => $this->service->isRequired($userId),
                    'remainingCodes' => $account ? count($account['backup_codes']) : 0,
                    'confirmedAt' => $account['confirmed_at'] ?? null,
                    'locked' => $account && $account['locked_until'] && strtotime((string) $account['locked_until']) > time(),
                    'canReset' => (bool) $account && $this->canReset($request, $userId),
                ];
            }
        }
        $notice = $request->getSession()->getSessionVar(self::SESSION_NOTICE);
        $request->getSession()->unsetSessionVar(self::SESSION_NOTICE);
        $requiredRoles = $this->service->requiredRoles();

        $this->display($request, 'admin.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.admin.title'),
            'siteAdmin' => $siteAdmin,
            'summary' => $siteAdmin ? $this->service->summary() : null,
            'pendingUsers' => $siteAdmin ? array_map(fn(array $row) => $row + ['lastLogin' => self::day($row['date_last_login'])], $this->service->pendingUsers(50)) : [],
            'query' => $query,
            'results' => $results,
            'searched' => $query !== '',
            'roles' => array_map(fn(int $role) => [
                'id' => $role,
                'label' => __('plugins.generic.ojsoneTwoFactor.role.' . $role),
                'checked' => in_array($role, $requiredRoles, true),
            ], OjsoneTwoFactorPlugin::SELECTABLE_ROLES),
            'requiredRolesText' => implode(', ', array_map(fn(int $role) => __('plugins.generic.ojsoneTwoFactor.role.' . $role), $requiredRoles)),
            'trustedDays' => $this->service->trustedDays(),
            'maxTrustedDays' => TwoFactorService::MAX_TRUSTED_DAYS,
            'issuer' => (string) $this->plugin->getSetting(Application::CONTEXT_SITE, 'issuer'),
            'issuerDefault' => $this->plugin->issuer(),
            'keySource' => KeyStore::source(),
            'keyPath' => (string) KeyStore::filePath(),
            'keyInWebRoot' => KeyStore::filesDirInsideWebRoot(),
            'derivedWeak' => KeyStore::derivedIsWeak(),
            'backUrl' => $siteAdmin ? $request->url('index', 'admin', 'settings') : $request->url(null, 'twofactor', 'security'),
            'backLabel' => $siteAdmin ? __('plugins.generic.ojsoneTwoFactor.backToSiteSettings') : __('plugins.generic.ojsoneTwoFactor.backToSecurity'),
            'notice' => is_array($notice) ? $notice : null,
            'removeWord' => __('plugins.generic.ojsoneTwoFactor.admin.removeWord'),
            'removeNeedsCode' => $this->service->isEnrolled((int) $request->getUser()->getId()),
            'removeCommand' => 'php ' . $this->plugin->getPluginPath() . '/tools/resetTwoFactor.php --remove-all-data',
            'resetCommand' => 'php ' . $this->plugin->getPluginPath() . '/tools/resetTwoFactor.php ' . __('plugins.generic.ojsoneTwoFactor.admin.recovery.usernamePlaceholder'),
        ], true);
    }

    public function saveSettings($args, $request)
    {
        $this->requirePost($request);
        if (!$this->isSessionVerified($request)) {
            return $this->redirectToNextStep($request);
        }
        if (!Validation::isSiteAdmin()) {
            return $this->forbidden($request);
        }
        $roles = array_values(array_intersect(OjsoneTwoFactorPlugin::SELECTABLE_ROLES, array_map('intval', (array) $request->getUserVar('requiredRoles'))));
        $days = max(0, min(TwoFactorService::MAX_TRUSTED_DAYS, (int) $request->getUserVar('trustedDays')));
        $issuer = mb_substr(trim((string) $request->getUserVar('issuer')), 0, 120);
        $this->plugin->updateSetting(Application::CONTEXT_SITE, 'requiredRoles', $roles, 'object');
        $this->plugin->updateSetting(Application::CONTEXT_SITE, 'trustedDays', $days, 'int');
        $this->plugin->updateSetting(Application::CONTEXT_SITE, 'issuer', $issuer, 'string');
        // Exemptions cached in this session were based on the old roles.
        $request->getSession()->unsetSessionVar(OjsoneTwoFactorPlugin::SESSION_EXEMPT);
        $this->backToAdmin($request, 'success', __('plugins.generic.ojsoneTwoFactor.notice.settingsSaved'));
    }

    /**
     * Delete the plugin's tables and settings before uninstalling it. Needs
     * the site administrator, the confirmation word and, if they use the
     * verification, a current code.
     */
    public function removeData($args, $request)
    {
        $this->requirePost($request);
        if (!$this->isSessionVerified($request)) {
            return $this->redirectToNextStep($request);
        }
        if (!Validation::isSiteAdmin()) {
            return $this->forbidden($request);
        }
        $word = __('plugins.generic.ojsoneTwoFactor.admin.removeWord');
        if (mb_strtoupper(trim((string) $request->getUserVar('confirmWord'))) !== mb_strtoupper($word)) {
            return $this->backToAdmin($request, 'error', __('plugins.generic.ojsoneTwoFactor.error.removeWord', ['word' => $word]));
        }
        $userId = (int) $request->getUser()->getId();
        if ($this->service->isEnrolled($userId) && !$this->service->verify($userId, (string) $request->getUserVar('code'), (string) $request->getRemoteAddr())['ok']) {
            return $this->backToAdmin($request, 'error', __('plugins.generic.ojsoneTwoFactor.error.confirmInvalid'));
        }
        $this->plugin->removeAllData();
        $this->clearTrustCookie($request);
        $session = $request->getSession();
        foreach ([OjsoneTwoFactorPlugin::SESSION_VERIFIED, OjsoneTwoFactorPlugin::SESSION_EXEMPT, OjsoneTwoFactorPlugin::SESSION_RETURN, self::SESSION_PENDING_SECRET, self::SESSION_CODES, self::SESSION_REPLACE, self::SESSION_NOTICE] as $name) {
            $session->unsetSessionVar($name);
        }
        $this->notify($userId, __('plugins.generic.ojsoneTwoFactor.notice.dataRemoved'), PKPNotification::NOTIFICATION_TYPE_SUCCESS);
        $request->redirect('index', 'admin', 'settings');
    }

    public function resetUser($args, $request)
    {
        $this->requirePost($request);
        if (!$this->isSessionVerified($request)) {
            return $this->redirectToNextStep($request);
        }
        if (!$this->canAdminister($request)) {
            return $this->forbidden($request);
        }
        $userId = (int) $request->getUserVar('userId');
        $target = $userId ? Repo::user()->get($userId, true) : null;
        if (!$target || !$this->canReset($request, $userId)) {
            return $this->backToAdmin($request, 'error', __('plugins.generic.ojsoneTwoFactor.error.cannotReset'));
        }
        $self = $userId === (int) $request->getUser()->getId();
        $this->service->remove($userId, (int) $request->getUser()->getId(), 'reset', (string) $request->getRemoteAddr(), $self ? session_id() : null);
        if ($self) {
            $this->clearTrustCookie($request);
        }
        $this->backToAdmin($request, 'success', __('plugins.generic.ojsoneTwoFactor.notice.reset', ['username' => $target->getUsername()]), (string) $request->getUserVar('q'));
    }

    private function canAdminister($request): bool
    {
        if (Validation::isSiteAdmin()) {
            return true;
        }
        $context = $request->getContext();
        $user = $request->getUser();
        return $context && $user && $user->hasRole([Role::ROLE_ID_MANAGER], (int) $context->getId());
    }

    /**
     * Site administrators can reset anyone, including other administrators
     * (the usual case: an administrator lost their phone). Journal managers
     * can reset the users OJS lets them administer in their journal.
     */
    private function canReset($request, int $userId): bool
    {
        if (Validation::isSiteAdmin()) {
            return true;
        }
        $context = $request->getContext();
        return $context && Validation::getAdministrationLevel($userId, (int) $request->getUser()->getId(), (int) $context->getId()) === Validation::ADMINISTRATION_FULL;
    }

    // Helpers

    /** Verified in this session, or not obliged to verify. */
    private function isSessionVerified($request): bool
    {
        return $this->plugin->isSessionVerified($request->getSession()) || $this->isExempt($request);
    }

    private function isExempt($request): bool
    {
        $session = $request->getSession();
        $userId = (int) $session->getUserId();
        return (int) $session->getSessionVar(OjsoneTwoFactorPlugin::SESSION_EXEMPT) === $userId
            || ((int) $session->getSessionVar('signedInAs') && !$this->service->isEnrolled($userId))
            || OjsoneTwoFactorPlugin::emergencyDisabled();
    }

    private function redirectToNextStep($request)
    {
        $session = $request->getSession();
        if ($this->plugin->isSessionVerified($session) || $this->isExempt($request)) {
            return $request->redirect(null, 'twofactor', 'security');
        }
        $enrolled = $this->service->isEnrolled((int) $request->getUser()->getId());
        $request->redirect(null, 'twofactor', $enrolled ? 'verify' : 'setup');
    }

    private function redirectAfterVerification($request)
    {
        $request->redirectUrl($this->returnUrl($request, true));
    }

    /** The page the user wanted before being asked for the code, if it is on this site. */
    private function returnUrl($request, bool $consume): string
    {
        $session = $request->getSession();
        $url = (string) $session->getSessionVar(OjsoneTwoFactorPlugin::SESSION_RETURN);
        if ($consume) {
            $session->unsetSessionVar(OjsoneTwoFactorPlugin::SESSION_RETURN);
        }
        $base = rtrim($request->getBaseUrl(), '/') . '/';
        if ($url !== '' && strncmp($url, $base, strlen($base)) === 0 && strpos($url, '/twofactor/') === false) {
            return $url;
        }
        return $request->getContext()
            ? $request->url(null, 'submissions')
            : $request->url(null, 'index');
    }

    private function back($request, string $type = '', string $message = '')
    {
        if ($message !== '') {
            $request->getSession()->setSessionVar(self::SESSION_NOTICE, ['type' => $type, 'message' => $message]);
        }
        $request->redirect(null, 'twofactor', 'security');
    }

    private function backToAdmin($request, string $type, string $message, string $query = '')
    {
        $request->getSession()->setSessionVar(self::SESSION_NOTICE, ['type' => $type, 'message' => $message]);
        $request->redirect(null, 'twofactor', 'admin', null, $query !== '' ? ['q' => $query] : null);
    }

    private function requirePost($request): void
    {
        if (!$request->isPost() || !$request->checkCSRF()) {
            header('HTTP/1.1 400 Bad Request');
            echo htmlspecialchars(__('form.csrfInvalid'), ENT_QUOTES, 'UTF-8');
            exit;
        }
    }

    private function forbidden($request)
    {
        http_response_code(403);
        $this->display($request, 'message.tpl', [
            'pageTitle' => __('plugins.generic.ojsoneTwoFactor.forbidden.title'),
            'message' => __('plugins.generic.ojsoneTwoFactor.forbidden.message'),
        ], false);
    }

    private function notify(int $userId, string $message, int $type): void
    {
        (new NotificationManager())->createTrivialNotification($userId, $type, ['contents' => $message]);
    }

    private function setTrustCookie($request, string $value): void
    {
        setcookie(OjsoneTwoFactorPlugin::COOKIE, $value, [
            'expires' => time() + $this->service->trustedDays() * 86400,
            'path' => $this->cookiePath($request),
            'secure' => $request->getProtocol() === 'https',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private function clearTrustCookie($request): void
    {
        if (isset($_COOKIE[OjsoneTwoFactorPlugin::COOKIE])) {
            setcookie(OjsoneTwoFactorPlugin::COOKIE, '', [
                'expires' => time() - 3600,
                'path' => $this->cookiePath($request),
                'secure' => $request->getProtocol() === 'https',
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
    }

    private function cookiePath($request): string
    {
        return rtrim((string) $request->getBasePath(), '/') . '/';
    }

    private function currentBrowserId(int $userId): int
    {
        $cookie = (string) ($_COOKIE[OjsoneTwoFactorPlugin::COOKIE] ?? '');
        return preg_match('/^(\d+)\./', $cookie, $parts) ? (int) $parts[1] : 0;
    }

    /** "Firefox on macOS" from a user-agent string; only for the list of trusted browsers. */
    private function browserLabel(string $userAgent): string
    {
        $browser = match (true) {
            str_contains($userAgent, 'Edg/') => 'Edge',
            str_contains($userAgent, 'OPR/') => 'Opera',
            str_contains($userAgent, 'Firefox/') => 'Firefox',
            str_contains($userAgent, 'Chrome/') => 'Chrome',
            str_contains($userAgent, 'Safari/') => 'Safari',
            default => __('plugins.generic.ojsoneTwoFactor.browser.unknown'),
        };
        $system = match (true) {
            str_contains($userAgent, 'iPhone'), str_contains($userAgent, 'iPad') => 'iOS',
            str_contains($userAgent, 'Android') => 'Android',
            str_contains($userAgent, 'Windows') => 'Windows',
            str_contains($userAgent, 'Mac OS X') => 'macOS',
            str_contains($userAgent, 'Linux') => 'Linux',
            default => '',
        };
        return $system === '' ? $browser : __('plugins.generic.ojsoneTwoFactor.browser.on', ['browser' => $browser, 'system' => $system]);
    }

    private function eventRows(array $events): array
    {
        return array_map(static fn(array $event) => [
            'label' => in_array($event['event'], TwoFactorService::EVENTS, true)
                ? __('plugins.generic.ojsoneTwoFactor.event.' . $event['event'])
                : $event['event'],
            'date' => self::day($event['created_at'], true),
            'byOther' => $event['actor_id'] !== null && (int) $event['actor_id'] !== (int) $event['user_id'],
            'ip' => $event['ip_address'],
        ], $events);
    }

    /** "2026-11-18" (or with the time) from a database date; a dash when empty. */
    private static function day($value, bool $withTime = false): string
    {
        $time = $value ? strtotime((string) $value) : false;
        return $time ? date($withTime ? 'Y-m-d H:i' : 'Y-m-d', $time) : '—';
    }

    /** The user manual in the interface language: Spanish, Portuguese, or English for any other. */
    private function manualFile(): string
    {
        $locale = \PKP\facades\Locale::getLocale();
        return match (true) {
            str_starts_with($locale, 'es') => 'manual-verificacion-dos-pasos.pdf',
            str_starts_with($locale, 'pt') => 'manual-verificacao-duas-etapas.pdf',
            default => 'manual-two-step-verification.pdf',
        };
    }

    private function display($request, string $template, array $variables, bool $backend): void
    {
        $this->_isBackendPage = $backend;
        $this->setupTemplate($request);
        $templateManager = TemplateManager::getManager($request);
        $templateManager->addStyleSheet('ojsoneTwoFactor', $this->plugin->assetUrl($request, 'css/twoFactor.css'), [
            'contexts' => $backend ? 'backend' : 'frontend',
        ]);
        $templateManager->assign($variables + [
            'csrfToken' => $request->getSession()->getCSRFToken(),
            'username' => $request->getUser() ? $request->getUser()->getUsername() : '',
            'signOutUrl' => $request->url(null, 'login', 'signOut'),
            'isBackend' => $backend,
            'cardHead' => $this->plugin->getTemplateResource('cardHead.tpl'),
            'brandLogo' => $this->plugin->getTemplateResource('logo.tpl'),
            'brandCredit' => $this->plugin->getTemplateResource('credit.tpl'),
            'manualUrl' => $this->plugin->assetUrl($request, 'docs/' . $this->manualFile()),
        ]);
        $templateManager->display($this->plugin->getTemplateResource($template));
    }
}
