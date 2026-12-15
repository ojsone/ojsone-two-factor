{**
 * OJS One · Two-step verification
 * Copyright (c) 2026 Tricahue Media Software SpA (OJS One) <https://ojsone.com>
 * Distributed under the GNU GPL v3 with additional terms under section 7
 * (author attribution in the interface). See LICENSE and NOTICE.
 *}
{include file="frontend/components/header.tpl" pageTitleTranslated=$pageTitle}

<div class="page ojs2fa ojs2fa--front">
	<div class="ojs2fa__card">
		{include file=$cardHead}
		<h1 class="ojs2fa__title">{$pageTitle|escape}</h1>
		<p class="ojs2fa__lead">{$message|escape}</p>
		<p class="ojs2fa__meta"><a href="{url page="index"}">{translate key="navigation.home"}</a></p>
	</div>
	<p class="ojs2fa__creditLine">{include file=$brandCredit}</p>
</div>

{include file="frontend/components/footer.tpl"}
