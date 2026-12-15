{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{**
 * The ten backup codes, shown only once.
 *}
{include file="frontend/components/header.tpl" pageTitleTranslated=$pageTitle}

<div class="page ojs2fa ojs2fa--front">
	<div class="ojs2fa__card">
		{include file=$cardHead}
		<h1 class="ojs2fa__title">{$pageTitle|escape}</h1>
		{if $reason === 'enabled'}
			<div class="ojs2fa__alert ojs2fa__alert--success" role="status">{translate key="plugins.generic.ojsoneTwoFactor.codes.enabled"}</div>
		{elseif $reason === 'replaced'}
			<div class="ojs2fa__alert ojs2fa__alert--success" role="status">{translate key="plugins.generic.ojsoneTwoFactor.codes.replaced"}</div>
		{/if}
		<p class="ojs2fa__lead">{translate key="plugins.generic.ojsoneTwoFactor.codes.lead"}</p>

		<ol class="ojs2fa__codes" id="ojs2fa-codes">
			{foreach from=$codes item=code}
				<li><code>{$code|escape}</code></li>
			{/foreach}
		</ol>

		<div class="ojs2fa__actions ojs2fa__noprint">
			<button type="button" class="ojs2fa__button ojs2fa__button--secondary" data-ojs2fa-download>{translate key="plugins.generic.ojsoneTwoFactor.codes.download"}</button>
			<button type="button" class="ojs2fa__button ojs2fa__button--secondary" data-ojs2fa-print>{translate key="plugins.generic.ojsoneTwoFactor.codes.print"}</button>
		</div>

		<p class="ojs2fa__help">{translate key="plugins.generic.ojsoneTwoFactor.codes.warning"}</p>

		<div class="ojs2fa__noprint">
			<label class="ojs2fa__check">
				<input type="checkbox" data-ojs2fa-saved>
				<span>{translate key="plugins.generic.ojsoneTwoFactor.codes.saved"}</span>
			</label>
			<a class="ojs2fa__button" href="{$continueUrl|escape}" data-ojs2fa-continue aria-disabled="true">{translate key="plugins.generic.ojsoneTwoFactor.codes.continue"}</a>
		</div>
	</div>
	<p class="ojs2fa__creditLine">{include file=$brandCredit}</p>
</div>

<script>
(function () {ldelim}
	var file = {$fileJson};
	var codes = Array.prototype.map.call(document.querySelectorAll('#ojs2fa-codes code'), function (el) {ldelim} return el.textContent; {rdelim});
	var download = document.querySelector('[data-ojs2fa-download]');
	var print = document.querySelector('[data-ojs2fa-print]');
	var saved = document.querySelector('[data-ojs2fa-saved]');
	var next = document.querySelector('[data-ojs2fa-continue]');
	download.addEventListener('click', function () {ldelim}
		var text = file.heading + '\n' + file.note + '\n\n' + codes.join('\n') + '\n';
		var link = document.createElement('a');
		link.href = URL.createObjectURL(new Blob([text], {ldelim} type: 'text/plain;charset=utf-8' {rdelim}));
		link.download = 'backup-codes.txt';
		document.body.appendChild(link);
		link.click();
		link.remove();
	{rdelim});
	print.addEventListener('click', function () {ldelim} window.print(); {rdelim});
	next.addEventListener('click', function (event) {ldelim}
		if (!saved.checked) {ldelim} event.preventDefault(); saved.focus(); {rdelim}
	{rdelim});
	saved.addEventListener('change', function () {ldelim}
		next.setAttribute('aria-disabled', saved.checked ? 'false' : 'true');
	{rdelim});
{rdelim})();
</script>

{include file="frontend/components/footer.tpl"}
