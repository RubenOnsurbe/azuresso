<?php

/**
 * front/redirect.php
 *
 * Initiates the OAuth2 flow by generating a state token (anti-CSRF)
 * and redirecting the user to the Microsoft Azure AD authorization endpoint.
 *
 * This page is deliberately PUBLIC (no GLPI session required).
 * Registered via $PLUGIN_HOOKS['anonymous_access']['azuresso'].
 */

// Tell GLPI this is a public endpoint (no authentication required)
define('GLPI_PUBLIC', true);

// Bootstrap GLPI (path: plugins/azuresso/front/ → 3 levels up → GLPI root)
$glpiRoot = dirname(__DIR__, 3);
require_once $glpiRoot . '/inc/includes.php';

use GlpiPlugin\Azuresso\SsoConfig;
use GlpiPlugin\Azuresso\OAuthClient;
use GlpiPlugin\Azuresso\Logger;

// Ensure session path is configured before writing state
Session::setPath();

Logger::info('redirect.php: solicitud recibida.');

// Show error on the login page if the plugin has not been configured yet
if (!SsoConfig::isConfigured()) {
    Logger::error('redirect.php: plugin no configurado — faltan credenciales en glpi_configs.');
    Session::addMessageAfterRedirect(
        'Azure SSO no está configurado. Contacte al administrador.',
        false,
        ERROR
    );
    Html::redirect($CFG_GLPI['url_base'] . '/index.php');
    exit;
}

// Generate a random state value bound to this session to prevent CSRF
$state = bin2hex(random_bytes(16));
$_SESSION['azuresso_oauth_state'] = $state;
Logger::info('redirect.php: state generado, redirigiendo a Azure AD.');

// Optionally persist a post-login redirect URL (only relative paths accepted)
if (!empty($_GET['redirect'])) {
    $rel = filter_var($_GET['redirect'], FILTER_SANITIZE_URL);
    // Accept only relative URLs to prevent open-redirect attacks
    if ($rel !== false && str_starts_with($rel, '/')) {
        $_SESSION['azuresso_post_login_redirect'] = $rel;
    }
}

$cfg = SsoConfig::getAll();

try {
    $client = new OAuthClient(
        $cfg['tenant_id'],
        $cfg['client_id'],
        $cfg['client_secret'],
        $cfg['redirect_uri']
    );

    $authUrl = $client->getAuthorizationUrl($state);
    Logger::info('redirect.php: URL de autorización generada.', ['url' => $authUrl]);
    session_write_close();
    header('Location: ' . $authUrl);
    exit;
} catch (\Throwable $e) {
    Logger::error('redirect.php: excepción al construir la URL de autorización: ' . $e->getMessage());
    Session::addMessageAfterRedirect('Error interno en Azure SSO. Consulte el log del plugin.', false, ERROR);
    session_write_close();
    header('Location: ' . $CFG_GLPI['url_base'] . '/index.php');
    exit;
}
