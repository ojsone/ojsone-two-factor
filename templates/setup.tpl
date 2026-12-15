{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * Configuration: scan the QR code and confirm with the first code.
 *}
{include file="frontend/components/header.tpl" pageTitleTranslated=$pageTitle}

<div class="page ojs2fa ojs2fa--front">
	<div class="ojs2fa__card ojs2fa__card--wide">
		{include file=$cardHead}
		<h1 class="ojs2fa__title">
			{if $replacing}
				{translate key="plugins.generic.ojsoneTwoFactor.setup.titleReplace"}
			{else}
				{$pageTitle|escape}
			{/if}
		</h1>
		<p class="ojs2fa__lead">
			{if $replacing}
				{translate key="plugins.generic.ojsoneTwoFactor.setup.leadReplace"}
			{elseif $required}
				{translate key="plugins.generic.ojsoneTwoFactor.setup.leadRequired"}
			{else}
				{translate key="plugins.generic.ojsoneTwoFactor.setup.lead"}
			{/if}
		</p>

		{if $error}
			<div class="ojs2fa__alert ojs2fa__alert--error" role="alert">{$error|escape}</div>
		{/if}

		<ol class="ojs2fa__steps">
			<li>
				<h2>{translate key="plugins.generic.ojsoneTwoFactor.setup.step1"}</h2>
				<p>{translate key="plugins.generic.ojsoneTwoFactor.setup.step1Help"}</p>
			</li>
			<li>
				<h2>{translate key="plugins.generic.ojsoneTwoFactor.setup.step2"}</h2>
				<div class="ojs2fa__qr">
					<div class="ojs2fa__qrImage">{$qrSvg}</div>
					<div class="ojs2fa__manual">
						<p>{translate key="plugins.generic.ojsoneTwoFactor.setup.manual"}</p>
						<dl>
							<dt>{translate key="plugins.generic.ojsoneTwoFactor.setup.manualAccount"}</dt>
							<dd>{$issuer|escape} ({$account|escape})</dd>
							<dt>{translate key="plugins.generic.ojsoneTwoFactor.setup.manualKey"}</dt>
							<dd><code class="ojs2fa__secret">{$secretFormatted|escape}</code></dd>
							<dt>{translate key="plugins.generic.ojsoneTwoFactor.setup.manualType"}</dt>
							<dd>{translate key="plugins.generic.ojsoneTwoFactor.setup.manualTypeValue"}</dd>
						</dl>
					</div>
				</div>
			</li>
			<li>
				<h2>{translate key="plugins.generic.ojsoneTwoFactor.setup.step3"}</h2>
				<form class="ojs2fa__form" method="post" action="{url page="twofactor" op="confirmSetup"}">
					<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
					<label class="ojs2fa__label" for="ojs2fa-code">{translate key="plugins.generic.ojsoneTwoFactor.verify.codeLabel"}</label>
					<input id="ojs2fa-code" class="ojs2fa__code" type="text" name="code" required inputmode="numeric" pattern="[0-9 ]*" autocomplete="one-time-code" maxlength="7" placeholder="000000">
					<button class="ojs2fa__button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.setup.submit"}</button>
				</form>
			</li>
		</ol>

		<p class="ojs2fa__meta">
			{translate key="plugins.generic.ojsoneTwoFactor.signedInAs" username=$username|escape}
			· {if $replacing}<a href="{url page="twofactor" op="security"}">{translate key="common.cancel"}</a>{else}<a href="{$signOutUrl|escape}">{translate key="plugins.generic.ojsoneTwoFactor.signOut"}</a>{/if}
		</p>
	</div>
	<p class="ojs2fa__creditLine">{include file=$brandCredit}</p>
</div>

{include file="frontend/components/footer.tpl"}
