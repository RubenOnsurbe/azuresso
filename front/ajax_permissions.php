<?php

/**
 * front/ajax_permissions.php
 *
 * AJAX endpoint: checks Azure AD / Graph API permission availability.
 * Returns a JSON array of permission-check results for the admin UI.
 *
 * Requires an authenticated admin session (config READ right).
 *
 * Response shape:
 *   [ { "key": string, "label": string, "ok": bool, "msg": string }, ... ]
 */

$glpiRoot = dirname(__DIR__, 3);
require_once $glpiRoot . '/inc/includes.php';

use GlpiPlugin\Azuresso\SsoConfig;

Session::checkRight('config', READ);

header('Content-Type: application/json; charset=utf-8');
// No caching — always return fresh data
header('Cache-Control: no-store');

$cfg = SsoConfig::getAll();
$result = [];

// ---------------------------------------------------------------------------
// Tiny cURL helper — returns [http_code, decoded_body_array]
// ---------------------------------------------------------------------------
function azperm_get(string $url, array $headers = [], int $timeout = 8): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    $body = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return [$code, $body !== false ? (json_decode((string) $body, true) ?? []) : []];
}

if (empty($cfg['tenant_id']) || empty($cfg['client_id']) || empty($cfg['client_secret'])) {
    $result[] = [
        'key' => 'config',
        'label' => 'Configuracion',
        'ok' => false,
        'msg' => 'Faltan credenciales (Tenant ID / Client ID / Secret)',
    ];
    echo json_encode($result, JSON_UNESCAPED_UNICODE);
    exit;
}

// ---------------------------------------------------------------------------
// 1. Token de aplicacion (client_credentials)
// ---------------------------------------------------------------------------
$tokenCh = curl_init(
    'https://login.microsoftonline.com/' . rawurlencode($cfg['tenant_id']) . '/oauth2/v2.0/token'
);
curl_setopt_array($tokenCh, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => http_build_query([
        'grant_type' => 'client_credentials',
        'client_id' => $cfg['client_id'],
        'client_secret' => $cfg['client_secret'],
        'scope' => 'https://graph.microsoft.com/.default',
    ]),
    CURLOPT_TIMEOUT => 8,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
]);
$tokenBody = curl_exec($tokenCh);
$tokenHttp = (int) curl_getinfo($tokenCh, CURLINFO_HTTP_CODE);
curl_close($tokenCh);

$tokenData = json_decode((string) $tokenBody, true) ?? [];
$appToken = $tokenData['access_token'] ?? null;

if ($appToken) {
    $result[] = ['key' => 'token', 'label' => 'Token Azure AD', 'ok' => true, 'msg' => 'Credenciales validas'];
} else {
    $errCode = $tokenData['error'] ?? "HTTP {$tokenHttp}";
    $result[] = ['key' => 'token', 'label' => 'Token Azure AD', 'ok' => false, 'msg' => 'Error: ' . $errCode];
}

// ---------------------------------------------------------------------------
// 2. OpenID Connect — login SSO accesible para el tenant
// ---------------------------------------------------------------------------
[$oidcHttp, $oidcData] = azperm_get(
    'https://login.microsoftonline.com/' . rawurlencode($cfg['tenant_id']) . '/.well-known/openid-configuration'
);
if ($oidcHttp === 200 && !empty($oidcData['issuer'])) {
    $result[] = ['key' => 'openid', 'label' => 'Login SSO (OpenID)', 'ok' => true, 'msg' => 'Tenant accesible'];
} else {
    $result[] = ['key' => 'openid', 'label' => 'Login SSO (OpenID)', 'ok' => false, 'msg' => "No accesible (HTTP {$oidcHttp})"];
}

// All remaining checks need the app token
if (!$appToken) {
    foreach ([
        'groups' => 'Grupos (Group.Read.All)',
        'users' => 'Usuarios (User.Read.All)',
        'photos' => 'Fotos de perfil',
    ] as $k => $l) {
        $result[] = ['key' => $k, 'label' => $l, 'ok' => false, 'msg' => 'Sin token de aplicacion'];
    }
    echo json_encode($result, JSON_UNESCAPED_UNICODE);
    exit;
}

$bearer = ["Authorization: Bearer {$appToken}"];

// ---------------------------------------------------------------------------
// 3. Group.Read.All — listar grupos
// ---------------------------------------------------------------------------
[$grpHttp,] = azperm_get(
    'https://graph.microsoft.com/v1.0/groups?$top=1&$select=id',
    array_merge($bearer, ['ConsistencyLevel: eventual'])
);
if ($grpHttp === 200) {
    $result[] = ['key' => 'groups', 'label' => 'Grupos (Group.Read.All)', 'ok' => true, 'msg' => 'Permiso concedido'];
} elseif ($grpHttp === 403) {
    $result[] = ['key' => 'groups', 'label' => 'Grupos (Group.Read.All)', 'ok' => false, 'msg' => 'Falta permiso Group.Read.All (403)'];
} else {
    $result[] = ['key' => 'groups', 'label' => 'Grupos (Group.Read.All)', 'ok' => false, 'msg' => "HTTP {$grpHttp}"];
}

// ---------------------------------------------------------------------------
// 4. User.Read.All — listar usuarios
// ---------------------------------------------------------------------------
[$usrHttp, $usrData] = azperm_get(
    'https://graph.microsoft.com/v1.0/users?$top=1&$select=id',
    $bearer
);
if ($usrHttp === 200) {
    $result[] = ['key' => 'users', 'label' => 'Usuarios (User.Read.All)', 'ok' => true, 'msg' => 'Permiso concedido'];
} elseif ($usrHttp === 403) {
    $result[] = ['key' => 'users', 'label' => 'Usuarios (User.Read.All)', 'ok' => false, 'msg' => 'Falta permiso User.Read.All (403)'];
} else {
    $result[] = ['key' => 'users', 'label' => 'Usuarios (User.Read.All)', 'ok' => false, 'msg' => "HTTP {$usrHttp}"];
}

// ---------------------------------------------------------------------------
// 5. Fotos de perfil — intentar acceder a la foto de un usuario concreto
// ---------------------------------------------------------------------------
$firstUserId = $usrData['value'][0]['id'] ?? null;
if ($firstUserId) {
    // A 200 means photo exists; 404 means user has no photo but permission is fine
    [$photoHttp,] = azperm_get(
        'https://graph.microsoft.com/v1.0/users/' . rawurlencode($firstUserId) . '/photo',
        $bearer
    );
    if ($photoHttp === 200 || $photoHttp === 404) {
        $result[] = ['key' => 'photos', 'label' => 'Fotos de perfil', 'ok' => true, 'msg' => 'Permiso concedido'];
    } elseif ($photoHttp === 403) {
        $result[] = ['key' => 'photos', 'label' => 'Fotos de perfil', 'ok' => false, 'msg' => 'Falta permiso (403)'];
    } else {
        $result[] = ['key' => 'photos', 'label' => 'Fotos de perfil', 'ok' => false, 'msg' => "HTTP {$photoHttp}"];
    }
} else {
    // If users endpoint succeeded but returned 0 users, treat photos as OK (same permission scope)
    if ($usrHttp === 200) {
        $result[] = ['key' => 'photos', 'label' => 'Fotos de perfil', 'ok' => true, 'msg' => 'Sin usuarios para verificar'];
    } else {
        $result[] = ['key' => 'photos', 'label' => 'Fotos de perfil', 'ok' => false, 'msg' => 'No se pudo verificar'];
    }
}

echo json_encode($result, JSON_UNESCAPED_UNICODE);
exit;
