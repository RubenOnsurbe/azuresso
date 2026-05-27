<?php

/**
 * front/ajax_groups.php
 *
 * AJAX endpoint: searches Azure AD groups by prefix.
 * Called from the admin config page to populate autocomplete suggestions.
 *
 * Requires an authenticated admin session (config READ right).
 * Returns a JSON array of group displayNames.
 */

$glpiRoot = dirname(__DIR__, 3);
require_once $glpiRoot . '/inc/includes.php';

use GlpiPlugin\Azuresso\SsoConfig;
use GlpiPlugin\Azuresso\OAuthClient;

Session::checkRight('config', READ);

header('Content-Type: application/json; charset=utf-8');

$query = trim($_GET['q'] ?? '');

// Need at least 2 chars to search
if (strlen($query) < 2) {
    echo json_encode([]);
    exit;
}

$cfg = SsoConfig::getAll();

if (empty($cfg['tenant_id']) || empty($cfg['client_id']) || empty($cfg['client_secret'])) {
    echo json_encode([]);
    exit;
}

try {
    $client = new OAuthClient(
        $cfg['tenant_id'],
        $cfg['client_id'],
        $cfg['client_secret'],
        $cfg['redirect_uri'] ?? ''
    );
    $appToken = $client->getClientCredentialsToken();
    $groups = $client->searchGroups($appToken, $query);
    echo json_encode($groups, JSON_UNESCAPED_UNICODE);
} catch (\Throwable) {
    echo json_encode([]);
}
exit;
