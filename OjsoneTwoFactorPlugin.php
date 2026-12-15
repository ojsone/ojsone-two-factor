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
use Illuminate\Support\Facades\Mail;
use PKP\mail\Mailable;
use APP\plugins\generic\ojsoneTwoFactor\classes\Migration\TwoFactorSchemaMigration;
use APP\plugins\generic\ojsoneTwoFactor\classes\Security\Crypto;
use APP\plugins\generic\ojsoneTwoFactor\classes\TwoFactorService;
use PKP\config\Config;
use PKP\core\APIRouter;
use PKP\core\PKPComponentRouter;
use PKP\core\PKPPageRouter;
use PKP\linkAction\LinkAction;
use PKP\linkAction\request\RedirectAction;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;
use PKP\security\Role;
use PKP\security\Validation;
use PKP\session\SessionManager;

class OjsoneTwoFactorPlugin extends GenericPlugin
{
    public const DEFAULT_ROLES = [Role::ROLE_ID_SITE_ADMIN, Role::ROLE_ID_MANAGER, Role::ROLE_ID_SUB_EDITOR];
    public const DEFAULT_TRUSTED_DAYS = 30;
    /** Roles the administrator can choose from, in display order. */
    public const SELECTABLE_ROLES = [
        Role::ROLE_ID_SITE_ADMIN, Role::ROLE_ID_MANAGER, Role::ROLE_ID_SUB_EDITOR,
        Role::ROLE_ID_ASSISTANT, Role::ROLE_ID_REVIEWER, Role::ROLE_ID_AUTHOR,
    ];

    /** Session variable: id of the user who completed the verification in this session. */
    public const SESSION_VERIFIED = 'ojsone2fa.verified';
    public const SESSION_RETURN = 'ojsone2fa.return';
    public const COOKIE = 'ojsone2fa_trusted';

    /** Pages a user can open while the verification is pending. */
    private const OPEN_PAGES = [
        'twofactor' => null,
        'login' => ['signOut', 'signOutAsUser'],
        'user' => ['setLocale'],
    ];

    private ?TwoFactorService $service = null;

    public function getName()
    {
        return 'ojsoneTwoFactorPlugin';
    }

    public function getDisplayName()
    {
        return __('plugins.generic.ojsoneTwoFactor.displayName');
    }

    public function getDescription()
    {
        return __('plugins.generic.ojsoneTwoFactor.description');
    }

    /** One configuration for the whole installation, enabled by the site administrator. */
    public function isSitePlugin()
    {
        return true;
    }

    public function register($category, $path, $mainContextId = null)
    {
        if (!parent::register($category, $path, $mainContextId)) {
            return false;
        }
        if ($this->getEnabled($mainContextId)) {
            Hook::add('Dispatcher::dispatch', [$this, 'enforce']);
            Hook::add('LoadHandler', [$this, 'loadHandler']);
            Hook::add('TemplateManager::display', [$this, 'addProfileTab']);
        }
        return true;
    }

    public function getInstallMigration()
    {
        return new TwoFactorSchemaMigration();
    }

    /**
     * Turning the plugin on recreates its tables if "Delete all plugin data"
     * removed them earlier, so it never runs without them.
     */
    public function setEnabled($enabled)
    {
        if ($enabled) {
            (new TwoFactorSchemaMigration())->up();
        }
        parent::setEnabled($enabled);
    }

    /**
     * Remove everything the plugin created: its three tables (keys, backup
     * codes, trusted browsers, activity), its settings and the key file. The plugin is left
     * turned off; delete it afterwards from the plugin list if wanted.
     *
     * OJS does not do this when a plugin is deleted: it only removes the
     * files, so this has to run first.
     */
    public function removeAllData(): void
    {
        (new TwoFactorSchemaMigration())->down();
        \APP\plugins\generic\ojsoneTwoFactor\classes\Security\KeyStore::remove();
        $this->service = null;
        \Illuminate\Support\Facades\DB::table('plugin_settings')
            ->where('plugin_name', strtolower($this->getName()))
            ->delete();
        $this->updateSetting(Application::CONTEXT_SITE, 'enabled', false, 'bool');
    }

    public function getActions($request, $actionArgs)
    {
        $actions = parent::getActions($request, $actionArgs);
        if (!$this->getEnabled()) {
            return $actions;
        }
        $url = $request->getDispatcher()->url($request, Application::ROUTE_PAGE, null, 'twofactor', 'admin');
        array_unshift($actions, new LinkAction('settings', new RedirectAction($url), __('plugins.generic.ojsoneTwoFactor.manage')));
        return $actions;
    }

    // Settings

    public function requiredRoles(): array
    {
        $roles = $this->getSetting(Application::CONTEXT_SITE, 'requiredRoles');
        if (!is_array($roles)) {
            return self::DEFAULT_ROLES;
        }
        return array_values(array_intersect(self::SELECTABLE_ROLES, array_map('intval', $roles)));
    }

    public function trustedDays(): int
    {
        $days = $this->getSetting(Application::CONTEXT_SITE, 'trustedDays');
        return $days === null ? self::DEFAULT_TRUSTED_DAYS : max(0, min(TwoFactorService::MAX_TRUSTED_DAYS, (int) $days));
    }

    /** Name shown in the authenticator app next to the code. */
    public function issuer(): string
    {
        $issuer = trim((string) $this->getSetting(Application::CONTEXT_SITE, 'issuer'));
        if ($issuer !== '') {
            return $issuer;
        }
        $request = Application::get()->getRequest();
        $site = $request->getSite();
        $context = $request->getContext();
        return trim((string) ($site ? $site->getLocalizedTitle() : ''))
            ?: trim((string) ($context ? $context->getLocalizedName() : ''))
            ?: 'OJS';
    }

    public function service(): TwoFactorService
    {
        return $this->service ??= (new TwoFactorService(Crypto::fromConfig(), $this->requiredRoles(), $this->trustedDays()))
            ->onLock([$this, 'sendLockNotice']);
    }

    /**
     * Tell the user by email that their verification was locked after too
     * many wrong codes: whoever typed them already knew the password. Sent
     * like the other OJS emails, with the [email] settings of config.inc.php
     * and the site's contact as sender; once per lock.
     */
    public function sendLockNotice(int $userId, int $lockedUntil, string $ip): void
    {
        $user = Repo::user()->get($userId, true);
        $site = Application::get()->getRequest()->getSite();
        if (!$user || $user->getDisabled() || !$user->getEmail() || !$site || !$site->getLocalizedContactEmail()) {
            return;
        }
        $siteName = trim((string) $site->getLocalizedTitle()) ?: 'OJS';
        $escape = static fn(string $text): string => htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
        $params = [
            'site' => $siteName,
            'username' => $user->getUsername(),
            'attempts' => TwoFactorService::MAX_ATTEMPTS,
            'minutes' => max(1, (int) ceil(($lockedUntil - time()) / 60)),
            'date' => date('Y-m-d H:i'),
            'ip' => $ip !== '' ? $ip : '—',
        ];
        $body = implode('', array_map(
            static fn(string $key) => '<p>' . nl2br($escape(__('plugins.generic.ojsoneTwoFactor.lockNotice.' . $key, $params))) . '</p>',
            ['greeting', 'body', 'details', 'advice']
        ));
        $mailable = (new Mailable())
            ->to($user->getEmail(), $user->getFullName())
            ->from($site->getLocalizedContactEmail(), $site->getLocalizedContactName())
            ->subject(__('plugins.generic.ojsoneTwoFactor.lockNotice.subject', $params))
            ->body($body);
        Mail::send($mailable);
    }

    // Enforcement

    /** Emergency switch in config.inc.php: [ojsone2fa] disabled = On */
    public static function emergencyDisabled(): bool
    {
        return (bool) Config::getVar('ojsone2fa', 'disabled', false);
    }

    /** Whether the user signed in to this session has completed the verification. */
    public function isSessionVerified($session): bool
    {
        $userId = (int) $session->getUserId();
        $verified = (int) $session->getSessionVar(self::SESSION_VERIFIED);
        if (!$userId || !$verified) {
            return false;
        }
        // While an administrator uses "Sign in as", the session belongs to
        // another user but the person at the keyboard is the administrator.
        return $verified === $userId || $verified === (int) $session->getSessionVar('signedInAs');
    }

    /**
     * Whether the session can be used without asking for anything. Checked
     * against the database on every request and never remembered in the
     * session: a session opened before the user set up the verification, or
     * before their role required it, has to pass it too.
     */
    public function isSessionAllowed($session): bool
    {
        $userId = (int) $session->getUserId();
        $personId = $this->personId($session);
        if (!$this->service()->isEnrolled($personId)) {
            return !$this->service()->isRequired($personId);
        }
        $verified = (int) $session->getSessionVar(self::SESSION_VERIFIED);
        if (!$verified) {
            return false;
        }
        // The last case is "Sign in as" used twice in a row: OJS only
        // remembers the second user, not who started.
        return $verified === $personId
            || ($personId !== $userId && Validation::getAdministrationLevel($personId, $verified) === Validation::ADMINISTRATION_FULL);
    }

    /**
     * The person at the keyboard: the administrator while they use "Sign in
     * as", otherwise the user of the session. The session variable alone is
     * not enough; OJS must allow that administrator to act as that user.
     */
    private function personId($session): int
    {
        $userId = (int) $session->getUserId();
        $administratorId = (int) $session->getSessionVar('signedInAs');
        return $administratorId && Validation::getAdministrationLevel($userId, $administratorId) === Validation::ADMINISTRATION_FULL
            ? $administratorId
            : $userId;
    }

    public function markVerified($session, int $userId): void
    {
        SessionManager::getManager()->regenerateSessionId();
        $session->setSessionVar(self::SESSION_VERIFIED, $userId);
    }

    /**
     * Runs on every request, after the generic plugins load and before the
     * handler. A user who must complete the verification can only open the
     * verification pages and sign out; anything else is redirected (pages) or
     * refused with 403 (API and AJAX components). Requests authenticated with
     * an API token have no session user and are not affected.
     */
    public function enforce($hookName, $args): bool
    {
        if (self::emergencyDisabled()) {
            return false;
        }
        $request = $args[0];
        $session = $request->getSession();
        $userId = (int) $session->getUserId();
        if (!$userId) {
            if ($session->getSessionVar(self::SESSION_VERIFIED)) {
                $session->unsetSessionVar(self::SESSION_VERIFIED);
            }
            return false;
        }
        if ($this->isSessionAllowed($session)) {
            return false;
        }

        $service = $this->service();
        $enrolled = $service->isEnrolled($userId);
        $impersonating = (bool) (int) $session->getSessionVar('signedInAs');
        if ($enrolled && !$impersonating && $service->isTrustedBrowser($userId, (string) ($_COOKIE[self::COOKIE] ?? ''))) {
            $this->markVerified($session, $userId);
            return false;
        }

        $router = $request->getRouter();
        // The theme's stylesheets are compiled and served through a component
        // request; without them the verification page loses the theme.
        if ($router instanceof PKPComponentRouter
            && $router->getRequestedComponent($request) === 'page.PageHandler'
            && $router->getRequestedOp($request) === 'css') {
            return false;
        }
        if ($router instanceof PKPPageRouter) {
            $page = (string) $router->getRequestedPage($request);
            $op = (string) $router->getRequestedOp($request);
            if (array_key_exists($page, self::OPEN_PAGES) && (self::OPEN_PAGES[$page] === null || in_array($op, self::OPEN_PAGES[$page], true))) {
                return false;
            }
            if ($impersonating) {
                // The administrator has to verify as themselves first.
                $request->redirectUrl($request->getDispatcher()->url($request, Application::ROUTE_PAGE, null, 'login', 'signOutAsUser'));
            }
            if ($request->getRequestMethod() === 'GET') {
                $session->setSessionVar(self::SESSION_RETURN, $request->getCompleteUrl());
            }
            $request->redirectUrl($request->getDispatcher()->url($request, Application::ROUTE_PAGE, null, 'twofactor', $enrolled ? 'verify' : 'setup'));
            return true;
        }

        $message = __('plugins.generic.ojsoneTwoFactor.blocked');
        header('HTTP/1.1 403 Forbidden');
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode($router instanceof APIRouter
            ? ['error' => 'plugins.generic.ojsoneTwoFactor.blocked', 'errorMessage' => $message]
            : ['status' => false, 'content' => $message]);
        exit;
    }

    public function loadHandler($hookName, $args): bool
    {
        $page = &$args[0];
        $handler = &$args[3];
        if ($page !== 'twofactor') {
            return false;
        }
        $handler = new TwoFactorHandler($this);
        return true;
    }

    /** Adds a "Two-step verification" tab to the user profile. */
    public function addProfileTab($hookName, $args): bool
    {
        $templateManager = $args[0];
        $template = $args[1];
        if ($template !== 'user/profile.tpl') {
            return false;
        }
        $request = Application::get()->getRequest();
        $url = $request->getDispatcher()->url($request, Application::ROUTE_PAGE, null, 'twofactor', 'profileTab');
        $label = htmlspecialchars(__('plugins.generic.ojsoneTwoFactor.tab'), ENT_QUOTES, 'UTF-8');
        $tab = '<li><a name="ojsoneTwoFactor" href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '">' . $label . '</a></li>';
        $templateManager->registerFilter('output', static function (string $output) use ($tab): string {
            $position = strpos($output, '<div id="profileTabs"');
            $end = $position === false ? false : strpos($output, '</ul>', $position);
            return $end === false ? $output : substr_replace($output, $tab . '</ul>', $end, 5);
        });
        return false;
    }

    public function assetUrl($request, string $file): string
    {
        $path = $this->getPluginPath() . '/' . $file;
        return $request->getBaseUrl() . '/' . $path . '?v=' . (int) @filemtime(\PKP\core\Core::getBaseDir() . '/' . $path);
    }
}

if (!PKP_STRICT_MODE) {
    class_alias(OjsoneTwoFactorPlugin::class, '\\OjsoneTwoFactorPlugin');
}
