{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * Tab added to the user profile.
 *}
<link rel="stylesheet" href="{$cssUrl|escape}">
<div class="ojs2fa ojs2fa--back ojs2fa--tab">
	<div class="ojs2fa__panel ojs2fa__panel--wide">
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.eyebrow"}</p>
		<h2>
			{if $enrolled}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineOn"}
			{elseif $required}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineRequired"}
			{else}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineOff"}
			{/if}
		</h2>
		{if $enrolled}
			<p>
				{translate key="plugins.generic.ojsoneTwoFactor.admin.codesLeft" number=$remainingCodes}
				· {translate key="plugins.generic.ojsoneTwoFactor.tab.browsers" number=$browserCount}
			</p>
			{if $lowCodes}<p class="ojs2fa__warning">{translate key="plugins.generic.ojsoneTwoFactor.security.codesLow"}</p>{/if}
			<a class="ojs2fa__button" href="{$securityUrl|escape}">{translate key="plugins.generic.ojsoneTwoFactor.tab.manage"}</a>
		{else}
			<p>{translate key="plugins.generic.ojsoneTwoFactor.security.subhead"}</p>
			<a class="ojs2fa__button" href="{$setupUrl|escape}">{translate key="plugins.generic.ojsoneTwoFactor.security.enable"}</a>
		{/if}
		<p class="ojs2fa__creditLine">{include file=$brandCredit}</p>
	</div>
</div>
