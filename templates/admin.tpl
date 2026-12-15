{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * Administration: which roles must use the verification, who is pending,
 * and resetting a user's configuration.
 *}
{extends file="layouts/backend.tpl"}

{block name="page"}
<div class="ojs2fa ojs2fa--back">
	<p class="ojs2fa__back"><a href="{$backUrl|escape}">← {$backLabel|escape}</a></p>
	<header class="ojs2fa__masthead">
		{include file=$brandLogo}
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.eyebrow"}</p>
		<h1 class="ojs2fa__headline">
			{if !$siteAdmin}
				{translate key="plugins.generic.ojsoneTwoFactor.admin.headlineManager"}
			{elseif !$summary.required}
				{translate key="plugins.generic.ojsoneTwoFactor.admin.headlineNone"}
			{elseif $summary.requiredPending == 0}
				{translate key="plugins.generic.ojsoneTwoFactor.admin.headlineDone" number=$summary.required}
			{elseif $summary.requiredPending == 1}
				{translate key="plugins.generic.ojsoneTwoFactor.admin.headlinePendingOne" total=$summary.required}
			{else}
				{translate key="plugins.generic.ojsoneTwoFactor.admin.headlinePending" number=$summary.requiredPending total=$summary.required}
			{/if}
		</h1>
		{if $requiredRolesText}
			<p class="ojs2fa__subhead">{translate key="plugins.generic.ojsoneTwoFactor.admin.requiredFor" roles=$requiredRolesText|escape}</p>
		{else}
			<p class="ojs2fa__subhead">{translate key="plugins.generic.ojsoneTwoFactor.admin.requiredForNone"}</p>
		{/if}
	</header>

	{if $notice}
		<div class="ojs2fa__alert ojs2fa__alert--{if $notice.type === 'error'}error{else}success{/if}" role="{if $notice.type === 'error'}alert{else}status{/if}">{$notice.message|escape}</div>
	{/if}

	{if $siteAdmin && $keySource === 'derived'}
		<div class="ojs2fa__alert ojs2fa__alert--error" role="alert">
			<p><strong>{translate key="plugins.generic.ojsoneTwoFactor.admin.keyNoFileTitle"}</strong></p>
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.keyNoFile" path=$keyPath|escape}</p>
			{if $derivedWeak}<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.keyNoFileWeak"}</p>{/if}
		</div>
	{elseif $siteAdmin && $keyInWebRoot}
		<div class="ojs2fa__alert ojs2fa__alert--error" role="alert">
			<p><strong>{translate key="plugins.generic.ojsoneTwoFactor.admin.keyWebRootTitle"}</strong></p>
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.keyWebRoot"}</p>
		</div>
	{/if}

	{if $siteAdmin}
		<ul class="ojs2fa__kpis ojs2fa__kpis--three">
			<li>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.admin.kpiRequired"}</span>
				<strong class="ojs2fa__kpiValue">{$summary.required}</strong>
			</li>
			<li>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.admin.kpiReady"}</span>
				<strong class="ojs2fa__kpiValue">{$summary.requiredEnrolled}</strong>
			</li>
			<li{if $summary.requiredPending} class="is-warning"{/if}>
				<span class="ojs2fa__kpiLabel">{translate key="plugins.generic.ojsoneTwoFactor.admin.kpiPending"}</span>
				<strong class="ojs2fa__kpiValue">{$summary.requiredPending}</strong>
				<span class="ojs2fa__kpiMeta">{translate key="plugins.generic.ojsoneTwoFactor.admin.kpiPendingHelp"}</span>
			</li>
		</ul>

		<section class="ojs2fa__section">
			<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.settings"}</p>
			<form class="ojs2fa__panel ojs2fa__panel--wide" method="post" action="{url page="twofactor" op="saveSettings"}">
				<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
				<fieldset class="ojs2fa__fieldset">
					<legend>{translate key="plugins.generic.ojsoneTwoFactor.admin.roles"}</legend>
					<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.rolesHelp"}</p>
					{foreach from=$roles item=role}
						<label class="ojs2fa__check">
							<input type="checkbox" name="requiredRoles[]" value="{$role.id|escape}"{if $role.checked} checked{/if}>
							<span>{$role.label|escape}</span>
						</label>
					{/foreach}
				</fieldset>
				<div class="ojs2fa__field">
					<label class="ojs2fa__label" for="ojs2fa-days">{translate key="plugins.generic.ojsoneTwoFactor.admin.trustedDays"}</label>
					<input id="ojs2fa-days" type="number" name="trustedDays" min="0" max="{$maxTrustedDays|escape}" value="{$trustedDays|escape}">
					<p class="ojs2fa__hint">{translate key="plugins.generic.ojsoneTwoFactor.admin.trustedDaysHelp" max=$maxTrustedDays}</p>
				</div>
				<div class="ojs2fa__field">
					<label class="ojs2fa__label" for="ojs2fa-issuer">{translate key="plugins.generic.ojsoneTwoFactor.admin.issuer"}</label>
					<input id="ojs2fa-issuer" type="text" name="issuer" maxlength="120" value="{$issuer|escape}" placeholder="{$issuerDefault|escape}">
					<p class="ojs2fa__hint">{translate key="plugins.generic.ojsoneTwoFactor.admin.issuerHelp"}</p>
				</div>
				<div class="ojs2fa__field">
					<p class="ojs2fa__label">{translate key="plugins.generic.ojsoneTwoFactor.admin.key"}</p>
					<p class="ojs2fa__hint">
						{if $keySource === 'config'}
							{translate key="plugins.generic.ojsoneTwoFactor.admin.keyConfig"}
						{elseif $keySource === 'file'}
							{translate key="plugins.generic.ojsoneTwoFactor.admin.keyFile" path=$keyPath|escape}
						{else}
							{translate key="plugins.generic.ojsoneTwoFactor.admin.keyDerived"}
						{/if}
					</p>
				</div>
				<button class="ojs2fa__button" type="submit">{translate key="common.save"}</button>
			</form>
		</section>

		{if $pendingUsers}
		<section class="ojs2fa__section">
			<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.pendingList"}</p>
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.pendingListHelp"}</p>
			<table class="ojs2fa__table">
				<thead>
					<tr>
						<th scope="col">{translate key="user.username"}</th>
						<th scope="col">{translate key="user.email"}</th>
						<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.admin.lastLogin"}</th>
					</tr>
				</thead>
				<tbody>
					{foreach from=$pendingUsers item=pending}
						<tr>
							<td>{$pending.username|escape}</td>
							<td>{$pending.email|escape}</td>
							<td>{$pending.lastLogin|escape}</td>
						</tr>
					{/foreach}
				</tbody>
			</table>
		</section>
		{/if}
	{/if}

	<section class="ojs2fa__section">
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.reset"}</p>
		<p>{if $siteAdmin}{translate key="plugins.generic.ojsoneTwoFactor.admin.resetHelp"}{else}{translate key="plugins.generic.ojsoneTwoFactor.admin.resetHelpManager"}{/if}</p>
		<p class="ojs2fa__support">{translate key="plugins.generic.ojsoneTwoFactor.admin.support"} <a href="{translate key="plugins.generic.ojsoneTwoFactor.admin.supportUrl"}?utm_source=plugin-2fa&amp;utm_medium=referral&amp;utm_content=support" target="_blank" rel="noopener">{translate key="plugins.generic.ojsoneTwoFactor.admin.supportLink"} →</a></p>
		<form class="ojs2fa__search" method="get" action="{url page="twofactor" op="admin"}">
			<label class="pkp_screen_reader" for="ojs2fa-q">{translate key="plugins.generic.ojsoneTwoFactor.admin.search"}</label>
			<input id="ojs2fa-q" type="search" name="q" value="{$query|escape}" placeholder="{translate key="plugins.generic.ojsoneTwoFactor.admin.searchPlaceholder"}">
			<button class="pkp_button" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.admin.search"}</button>
		</form>
		{if $searched}
			{if $results}
				<table class="ojs2fa__table">
					<thead>
						<tr>
							<th scope="col">{translate key="user.username"}</th>
							<th scope="col">{translate key="common.name"}</th>
							<th scope="col">{translate key="plugins.generic.ojsoneTwoFactor.security.status"}</th>
							<th scope="col"><span class="pkp_screen_reader">{translate key="common.action"}</span></th>
						</tr>
					</thead>
					<tbody>
						{foreach from=$results item=result}
							<tr>
								<td>{$result.username|escape}<br><small>{$result.email|escape}</small></td>
								<td>{$result.name|escape}</td>
								<td>
									{if $result.enrolled}
										<span class="ojs2fa__tag ojs2fa__tag--on">{translate key="plugins.generic.ojsoneTwoFactor.security.statusOn"}</span>
										<small>{translate key="plugins.generic.ojsoneTwoFactor.admin.codesLeft" number=$result.remainingCodes}</small>
										{if $result.locked}<span class="ojs2fa__tag ojs2fa__tag--warn">{translate key="plugins.generic.ojsoneTwoFactor.admin.locked"}</span>{/if}
									{elseif $result.required}
										<span class="ojs2fa__tag ojs2fa__tag--warn">{translate key="plugins.generic.ojsoneTwoFactor.admin.statusPending"}</span>
									{else}
										<span class="ojs2fa__tag">{translate key="plugins.generic.ojsoneTwoFactor.admin.statusOptional"}</span>
									{/if}
								</td>
								<td>
									{if $result.canReset}
										<form method="post" action="{url page="twofactor" op="resetUser"}" data-ojs2fa-confirm="{translate key="plugins.generic.ojsoneTwoFactor.admin.resetConfirm" username=$result.username|escape}">
											<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
											<input type="hidden" name="userId" value="{$result.id|escape}">
											<input type="hidden" name="q" value="{$query|escape}">
											<button class="pkp_button pkp_button_offset" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.admin.resetSubmit"}</button>
										</form>
									{/if}
								</td>
							</tr>
						{/foreach}
					</tbody>
				</table>
			{else}
				<p class="ojs2fa__empty">{translate key="plugins.generic.ojsoneTwoFactor.admin.noResults"}</p>
			{/if}
		{/if}
	</section>

	{if $siteAdmin}
	<section class="ojs2fa__section">
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.recovery"}</p>
		<div class="ojs2fa__panel ojs2fa__panel--wide">
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.recoveryHelp"}</p>
			<pre class="ojs2fa__pre">{$resetCommand|escape}</pre>
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.emergencyHelp"}</p>
			<pre class="ojs2fa__pre">[ojsone2fa]
disabled = On</pre>
		</div>
	</section>
	{/if}

	{if $siteAdmin}
	<section class="ojs2fa__section">
		<p class="ojs2fa__eyebrow">{translate key="plugins.generic.ojsoneTwoFactor.admin.remove"}</p>
		<form class="ojs2fa__panel ojs2fa__panel--wide ojs2fa__panel--danger" method="post" action="{url page="twofactor" op="removeData"}" data-ojs2fa-confirm="{translate key="plugins.generic.ojsoneTwoFactor.admin.removeConfirm"}">
			<p>{translate key="plugins.generic.ojsoneTwoFactor.admin.removeHelp"}</p>
			<input type="hidden" name="csrfToken" value="{$csrfToken|escape}">
			<div class="ojs2fa__field">
				<label class="ojs2fa__label" for="ojs2fa-remove-word">{translate key="plugins.generic.ojsoneTwoFactor.admin.removeWordLabel" word=$removeWord|escape}</label>
				<input id="ojs2fa-remove-word" type="text" name="confirmWord" required autocomplete="off">
			</div>
			{if $removeNeedsCode}
				<div class="ojs2fa__field">
					<label class="ojs2fa__label" for="ojs2fa-remove-code">{translate key="plugins.generic.ojsoneTwoFactor.security.currentCode"}</label>
					<input id="ojs2fa-remove-code" class="ojs2fa__code ojs2fa__code--small" type="text" name="code" required autocomplete="one-time-code" maxlength="9">
				</div>
			{/if}
			<button class="pkp_button pkp_button_offset" type="submit">{translate key="plugins.generic.ojsoneTwoFactor.admin.removeSubmit"}</button>
			<p class="ojs2fa__hint">{translate key="plugins.generic.ojsoneTwoFactor.admin.removeCli"}</p>
			<pre class="ojs2fa__pre">{$removeCommand|escape}</pre>
		</form>
	</section>
	{/if}

	<footer class="ojs2fa__footer">
		<span>{include file=$brandCredit} · <a href="{$manualUrl|escape}" target="_blank" rel="noopener">{translate key="plugins.generic.ojsoneTwoFactor.manual"}</a></span>
		<a href="{url page="twofactor" op="security"}">{translate key="plugins.generic.ojsoneTwoFactor.security.title"}</a>
	</footer>
</div>
<script>
document.querySelectorAll('[data-ojs2fa-confirm]').forEach(function (form) {ldelim}
	form.addEventListener('submit', function (event) {ldelim}
		if (!window.confirm(form.getAttribute('data-ojs2fa-confirm'))) {ldelim} event.preventDefault(); {rdelim}
	{rdelim});
{rdelim});
</script>
{/block}
