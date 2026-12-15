{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * Second step of the sign-in: the code from the app or a backup code.
 *}
{include file="frontend/components/header.tpl" pageTitleTranslated=$pageTitle}

<div class="page ojs2fa ojs2fa--front">
	<div class="ojs2fa__card">
		{include file=$cardHead}
		<h1 class="ojs2fa__title">{$pageTitle|escape}</h1>
		<p class="ojs2fa__lead">
			{if $useBackup}
				{translate key="plugins.generic.ojsoneTwoFactor.verify.leadBackup"}
			{else}
				{translate key="plugins.generic.ojsoneTwoFactor.verify.lead"}
			{/if}
		</p>

		{if $error}
			<div class="ojs2fa__alert ojs2fa__alert--error" role="alert">{$error|escape}</div>
		{/if}

		<form class="ojs2fa__form" method="post" action="{url page="twofactor" op="verifyCode"}">
			<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
			{if $useBackup}<input type="hidden" name="backup" value="1">{/if}
			<label class="ojs2fa__label" for="ojs2fa-code">
				{if $useBackup}
					{translate key="plugins.generic.ojsoneTwoFactor.verify.backupLabel"}
				{else}
					{translate key="plugins.generic.ojsoneTwoFactor.verify.codeLabel"}
				{/if}
			</label>
			{if $useBackup}
				<input id="ojs2fa-code" class="ojs2fa__code ojs2fa__code--backup" type="text" name="code" required autofocus autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="9" placeholder="XXXX-XXXX">
			{else}
				<input id="ojs2fa-code" class="ojs2fa__code" type="text" name="code" required autofocus inputmode="numeric" pattern="[0-9 ]*" autocomplete="one-time-code" maxlength="7" placeholder="000000">
			{/if}
			{if $trustedDays}
				<label class="ojs2fa__check">
					<input type="checkbox" name="trustBrowser" value="1">
					<span>{translate key="plugins.generic.ojsoneTwoFactor.verify.trust" days=$trustedDays}</span>
				</label>
			{/if}
			<button class="ojs2fa__button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.verify.submit"}</button>
		</form>

		<p class="ojs2fa__switch">
			{if $useBackup}
				<a href="{url page="twofactor" op="verify"}">{translate key="plugins.generic.ojsoneTwoFactor.verify.useApp"}</a>
			{else}
				<a href="{url page="twofactor" op="verify" backup=1}">{translate key="plugins.generic.ojsoneTwoFactor.verify.useBackup"}</a>
			{/if}
		</p>
		<p class="ojs2fa__help">{translate key="plugins.generic.ojsoneTwoFactor.verify.lost"}</p>
		<p class="ojs2fa__meta">
			{translate key="plugins.generic.ojsoneTwoFactor.signedInAs" username=$username|escape}
			· <a href="{$signOutUrl|escape}">{translate key="plugins.generic.ojsoneTwoFactor.signOut"}</a>
		</p>
	</div>
	<p class="ojs2fa__creditLine">{include file=$brandCredit}</p>
</div>

{include file="frontend/components/footer.tpl"}
