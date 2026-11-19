{include file="frontend/components/header.tpl" pageTitleTranslated=$pageTitle}

<div class="page ojs2fa ojs2fa--front">
	<div class="ojs2fa__card">
		{include file=$cardHead}
		<h1 class="ojs2fa__title">{$pageTitle|escape}</h1>
		<p class="ojs2fa__lead">{$message|escape}</p>
		<p class="ojs2fa__meta"><a href="{url page="index"}">{translate key="navigation.home"}</a></p>
	</div>
</div>

{include file="frontend/components/footer.tpl"}
