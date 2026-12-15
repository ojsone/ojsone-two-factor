{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * The user's own two-step verification settings.
 *}
{extends file="layouts/backend.tpl"}

{block name="page"}
<div class="ojs2fa ojs2fa--back">
	<p class="ojs2fa__back"><a href="{url page="user" op="profile"}">← {translate key="plugins.generic.ojsoneTwoFactor.backToProfile"}</a></p>
	<header class="ojs2fa__masthead">
		{include file=$brandLogo}
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.security.eyebrow"}</p>
		<h1 class="ojs2fa__headline">
			{if $enrolled}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineOn"}
			{elseif $required}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineRequired"}
			{else}
				{translate key="plugins.generic.ojsoneTwoFactor.security.headlineOff"}
			{/if}
		</h1>
		<p class="ojs2fa__subhead">{translate key="plugins.generic.ojsoneTwoFactor.security.subhead"}</p>
		{if !$enrolled && !$impersonating}
			<a class="ojs2fa__button" href="{url page="twofactor" op="setup"}">{translate key="plugins.generic.ojsoneTwoFactor.security.enable"}</a>
		{/if}
	</header>

	{if $notice}
		<div class="ojs2fa__alert ojs2fa__alert--{if $notice.type === 'error'}error{else}success{/if}" role="{if $notice.type === 'error'}alert{else}status{/if}">{$notice.message|escape}</div>
	{/if}
	{if $impersonating}
		<div class="ojs2fa__alert" role="status">{translate key="plugins.generic.ojsoneTwoFactor.security.impersonating"}</div>
	{/if}

	{if $enrolled}
		<ul class="ojs2fa__kpis">
			<li>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.security.status"}</span>
				<strong class="ojs2fa__kpiValue">{translate key="plugins.generic.ojsoneTwoFactor.security.statusOn"}</strong>
				<span class="ojs2fa__kpiMeta">{translate key="plugins.generic.ojsoneTwoFactor.security.since" date=$confirmedAt}</span>
			</li>
			<li{if $lowCodes} class="is-warning"{/if}>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.security.codesLeft"}</span>
				<strong class="ojs2fa__kpiValue">{$remainingCodes}<small>/10</small></strong>
				<span class="ojs2fa__kpiMeta">{if $lowCodes}{translate key="plugins.generic.ojsoneTwoFactor.security.codesLow"}{else}{translate key="plugins.generic.ojsoneTwoFactor.security.codesOk"}{/if}</span>
			</li>
			<li>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.security.browsers"}</span>
				<strong class="ojs2fa__kpiValue">{$browsers|@count}</strong>
				<span class="ojs2fa__kpiMeta">{if $trustedDays}{translate key="plugins.generic.ojsoneTwoFactor.security.browsersDays" days=$trustedDays}{else}{translate key="plugins.generic.ojsoneTwoFactor.security.browsersOff"}{/if}</span>
			</li>
		</ul>

		{if !$impersonating}
		<section class="ojs2fa__section">
			<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.security.manage"}</p>
			<div class="ojs2fa__grid">
				<form class="ojs2fa__panel" method="post" action="{url page="twofactor" op="securityAction"}">
					<h2>{translate key="plugins.generic.ojsoneTwoFactor.security.regenerate"}</h2>
					<p>{translate key="plugins.generic.ojsoneTwoFactor.security.regenerateHelp"}</p>
					<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
					<input type="hidden" name="action" value="regenerate">
					<label class="ojs2fa__label" for="ojs2fa-regenerate">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCode"}</label>
					<input id="ojs2fa-regenerate" class="ojs2fa__code ojs2fa__code--small" type="text" name="code" required autocomplete="one-time-code" maxlength="9" placeholder="000000">
					<p class="ojs2fa__hint ojs2fa__hint--field">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCodeHelp"}</p>
					<button class="pkp_button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.security.regenerateSubmit"}</button>
				</form>

				<form class="ojs2fa__panel" method="post" action="{url page="twofactor" op="securityAction"}">
					<h2>{translate key="plugins.generic.ojsoneTwoFactor.security.replace"}</h2>
					<p>{translate key="plugins.generic.ojsoneTwoFactor.security.replaceHelp"}</p>
					<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
					<input type="hidden" name="action" value="replace">
					<label class="ojs2fa__label" for="ojs2fa-replace">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCode"}</label>
					<input id="ojs2fa-replace" class="ojs2fa__code ojs2fa__code--small" type="text" name="code" required autocomplete="one-time-code" maxlength="9" placeholder="000000">
					<p class="ojs2fa__hint ojs2fa__hint--field">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCodeHelp"}</p>
					<button class="pkp_button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.security.replaceSubmit"}</button>
				</form>

				<form class="ojs2fa__panel" method="post" action="{url page="twofactor" op="securityAction"}">
					<h2>{translate key="plugins.generic.ojsoneTwoFactor.security.disable"}</h2>
					{if $required}
						<p>{translate key="plugins.generic.ojsoneTwoFactor.security.disableRequired"}</p>
					{else}
						<p>{translate key="plugins.generic.ojsoneTwoFactor.security.disableHelp"}</p>
						<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
						<input type="hidden" name="action" value="disable">
						<label class="ojs2fa__label" for="ojs2fa-disable">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCode"}</label>
						<input id="ojs2fa-disable" class="ojs2fa__code ojs2fa__code--small" type="text" name="code" required autocomplete="one-time-code" maxlength="9" placeholder="000000">
					<p class="ojs2fa__hint ojs2fa__hint--field">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCodeHelp"}</p>
						<button class="pkp_button pkp_button_offset" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.security.disableSubmit"}</button>
					{/if}
				</form>
			</div>
		</section>
		{/if}

		<section class="ojs2fa__section">
			<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.security.browsers"}</p>
			{if $browsers}
				<table class="ojs2fa__table">
					<thead>
						<tr>
							<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.security.browser"}</th>
							<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.security.browserAdded"}</th>
							<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.security.browserUsed"}</th>
							<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.security.browserExpires"}</th>
							<th scope="col"><span class="pkp_screen_reader">{translate key="common.action"}</span></th>
						</tr>
					</thead>
					<tbody>
						{foreach from=$browsers item=browser}
							<tr>
								<td>{$browser.label|escape}{if $browser.current} <span class="ojs2fa__tag">{translate key="plugins.generic.ojsoneTwoFactor.security.thisBrowser"}</span>{/if}</td>
								<td>{$browser.created|escape}</td>
								<td>{$browser.used|escape}</td>
								<td>{$browser.expires|escape}</td>
								<td>
									{if !$impersonating}
									<form method="post" action="{url page="twofactor" op="securityAction"}">
										<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
										<input type="hidden" name="action" value="revoke">
										<input type="hidden" name="browserId" value="{$browser.browser_id|escape}">
										<button class="ojs2fa__link" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.security.revoke"}</button>
									</form>
									{/if}
								</td>
							</tr>
						{/foreach}
					</tbody>
				</table>
				{if !$impersonating}
				<form method="post" action="{url page="twofactor" op="securityAction"}">
					<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
					<input type="hidden" name="action" value="revokeAll">
					<button class="pkp_button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.security.revokeAll"}</button>
				</form>
				{/if}
			{else}
				<p class="ojs2fa__empty">{translate key="plugins.generic.ojsoneTwoFactor.security.noBrowsers"}</p>
			{/if}
		</section>

		{if $events}
		<section class="ojs2fa__section">
			<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.security.activity"}</p>
			<ul class="ojs2fa__events">
				{foreach from=$events item=event}
					<li>
						<span class="ojs2fa__eventDate">{$event.date|escape}</span>
						<span>{$event.label|escape}{if $event.byOther} · {translate key="plugins.generic.ojsoneTwoFactor.security.byAdmin"}{/if}</span>
						{if $event.ip}<span class="ojs2fa__eventIp">{$event.ip|escape}</span>{/if}
					</li>
				{/foreach}
			</ul>
		</section>
		{/if}
	{/if}

	<footer class="ojs2fa__footer">
		<span>{include file=$brandCredit} · <a href="{$manualUrl|escape}" target="_blank" rel="noopener">{translate key="plugins.generic.ojsoneTwoFactor.manual"}</a></span>
		{if $canAdminister}<a href="{url page="twofactor" op="admin"}">{translate key="plugins.generic.ojsoneTwoFactor.admin.title"}</a>{/if}
	</footer>
</div>
{/block}
