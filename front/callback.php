<?php

/**
 * front/callback.php
 *
 * OAuth2 callback — Azure AD redirects here after the user authenticates.
 *
 * This page is deliberately PUBLIC (no GLPI session required).
 * Registered via $PLUGIN_HOOKS['anonymous_access']['azuresso'].
 *
 * Flow:
 *   1. Validate the state parameter (anti-CSRF).
 *   2. Exchange the authorization code for an access token.
 *   3. Fetch the user profile from Microsoft Graph.
 *   4. Find or optionally create the matching GLPI user.
 *   5. Initialize the GLPI session and redirect to the dashboard.
 */

// Tell GLPI this is a public endpoint (no authentication required)
define('GLPI_PUBLIC', true);

$glpiRoot = dirname(__DIR__, 3);
require_once $glpiRoot . '/inc/includes.php';

use GlpiPlugin\Azuresso\SsoConfig;
use GlpiPlugin\Azuresso\OAuthClient;
use GlpiPlugin\Azuresso\Logger;
use GlpiPlugin\Azuresso\ProfileRule;

Logger::info('callback.php: solicitud recibida.', [
    'has_code' => !empty($_GET['code']),
    'has_state' => !empty($_GET['state']),
    'has_error' => !empty($_GET['error']),
]);

// ---------------------------------------------------------------------------
// Helper: abort with an error message and redirect to the login page
// ---------------------------------------------------------------------------
$abort = static function (string $message) use (&$CFG_GLPI): never {
    Logger::error('callback.php [ABORT]: ' . $message);
    Session::addMessageAfterRedirect(
        htmlspecialchars($message, ENT_QUOTES, 'UTF-8'),
        false,
        ERROR
    );
    Html::redirect($CFG_GLPI['url_base'] . '/index.php');
    exit;
};

// ---------------------------------------------------------------------------
// 1. Validate the OAuth2 state parameter (CSRF protection)
// ---------------------------------------------------------------------------
$receivedState = $_GET['state'] ?? '';
$storedState = $_SESSION['azuresso_oauth_state'] ?? '';
unset($_SESSION['azuresso_oauth_state']);

if (
    empty($receivedState)
    || empty($storedState)
    || !hash_equals($storedState, $receivedState)
) {
    Logger::error('callback.php: state inválido.', [
        'received_empty' => empty($receivedState),
        'stored_empty' => empty($storedState),
    ]);
    $abort('Error de seguridad SSO: el parámetro "state" no es válido. Intente de nuevo.');
}

Logger::info('callback.php: state validado correctamente.');

// ---------------------------------------------------------------------------
// 2. Check for authorization errors returned by Azure AD
// ---------------------------------------------------------------------------
if (!empty($_GET['error'])) {
    $desc = $_GET['error_description'] ?? $_GET['error'];
    $abort("Azure AD devolvió un error: {$desc}");
}

if (empty($_GET['code'])) {
    $abort('No se recibió el código de autorización de Azure AD.');
}

// ---------------------------------------------------------------------------
// 3. Exchange code → access token → user profile
// ---------------------------------------------------------------------------
$cfg = SsoConfig::getAll();
Logger::info('callback.php: intercambiando código por token...');

try {
    $client = new OAuthClient(
        $cfg['tenant_id'],
        $cfg['client_id'],
        $cfg['client_secret'],
        $cfg['redirect_uri']
    );

    $tokenData = $client->exchangeCodeForToken($_GET['code']);
    Logger::info('callback.php: token obtenido correctamente.');

    $userInfo = $client->getUserInfo($tokenData['access_token']);
    Logger::info('callback.php: perfil de usuario obtenido desde Graph.', [
        'upn' => $userInfo['userPrincipalName'] ?? '(vacío)',
        'mail' => $userInfo['mail'] ?? '(vacío)',
    ]);

    // Fetch Azure AD groups for profile-rule matching (requires GroupMember.Read.All)
    $azureGroups = $client->getUserGroups($tokenData['access_token']);
    Logger::info('callback.php: grupos de Azure obtenidos.', ['count' => count($azureGroups)]);

} catch (\RuntimeException $e) {
    $abort('Error durante la autenticación SSO: ' . $e->getMessage());
}

// ---------------------------------------------------------------------------
// 4. Extract and normalise user data from the Graph response
// ---------------------------------------------------------------------------
// "mail" is the primary SMTP address; "userPrincipalName" is the UPN (fallback)
$email = strtolower(trim($userInfo['mail'] ?? $userInfo['userPrincipalName'] ?? ''));
$upn = strtolower(trim($userInfo['userPrincipalName'] ?? ''));
$firstname = trim($userInfo['givenName'] ?? '');
$realname = trim($userInfo['surname'] ?? '');

// Use the UPN as the GLPI login name (guaranteed unique within a tenant)
$login = $upn ?: $email;

if (empty($login)) {
    $abort('No se pudo determinar el nombre de usuario desde Microsoft Graph.');
}

// ---------------------------------------------------------------------------
// 5. Find or create the GLPI user
// ---------------------------------------------------------------------------
$glpiUser = new User();
$found = false;
Logger::info('callback.php: buscando usuario en GLPI.', ['login' => $login]);

// First try an exact match on the login / name field
if ($glpiUser->getFromDBbyName($login)) {
    $found = true;
    Logger::info('callback.php: usuario encontrado por nombre de login.');
}

// Fallback: search by email address
if (!$found && !empty($email)) {
    $rows = $glpiUser->find(['name' => $email], [], 1);
    if (!empty($rows)) {
        $glpiUser->getFromDB(array_key_first($rows));
        $found = true;
        Logger::info('callback.php: usuario encontrado por email.');
    }
}

if (!$found) {
    // Auto-create is disabled → inform the administrator
    if ($cfg['auto_create_user'] !== '1') {
        Logger::error('callback.php: usuario no existe y auto-creación desactivada.', ['login' => $login]);
        $abort(
            "El usuario '{$login}' no existe en GLPI. "
            . 'Active la creación automática en la configuración del plugin o cree el usuario manualmente.'
        );
    }

    Logger::info('callback.php: creando nuevo usuario en GLPI.', ['login' => $login]);

    // Create a new GLPI user
    $newUser = new User();
    $userId = $newUser->add([
        'name' => $login,
        'realname' => $realname,
        'firstname' => $firstname,
        'authtype' => Auth::EXTERNAL,
        'auths_id' => 0,
        'is_active' => 1,
        'language' => 'es_ES',
    ]);

    if (!$userId) {
        Logger::error('callback.php: fallo al crear el usuario en GLPI.', ['login' => $login]);
        $abort('No se pudo crear el usuario en GLPI. Compruebe los registros del servidor.');
    }

    Logger::info('callback.php: usuario creado.', ['users_id' => $userId]);

    // Store the email address
    if (!empty($email)) {
        $userEmail = new UserEmail();
        $userEmail->add([
            'users_id' => $userId,
            'is_default' => 1,
            'email' => $email,
        ]);
    }

    // Determine profile via rules (domain / group) or fall back to default
    $matchedRule = ProfileRule::findMatch($email, $azureGroups ?? []);
    if ($matchedRule) {
        $assignProfile = (int) $matchedRule['profiles_id'];
        $assignEntity = (int) $matchedRule['entities_id'];
        $assignRecursive = (int) $matchedRule['is_recursive'];
        Logger::info('callback.php: regla de perfil coincidente.', [
            'rule_type' => $matchedRule['rule_type'],
            'rule_value' => $matchedRule['rule_value'],
            'profile' => $assignProfile,
        ]);
    } else {
        $assignProfile = (int) $cfg['default_profile'];
        $assignEntity = 0;
        $assignRecursive = 1;
        Logger::info('callback.php: sin regla coincidente, usando perfil por defecto.', [
            'profile' => $assignProfile,
        ]);
    }

    if ($assignProfile > 0) {
        // Remove any profiles auto-assigned by GLPI during User::add() (e.g. Self-Service)
        $profileUser = new Profile_User();
        $autoAssigned = $profileUser->find(['users_id' => $userId]);
        foreach ($autoAssigned as $ap) {
            $profileUser->delete(['id' => $ap['id']], true);
        }

        // Assign only the configured profile
        $profileUser->add([
            'users_id' => $userId,
            'profiles_id' => $assignProfile,
            'entities_id' => $assignEntity,
            'is_recursive' => $assignRecursive,
        ]);
        Logger::info('callback.php: perfil asignado al usuario.', ['profiles_id' => $assignProfile]);
    }

    $glpiUser = $newUser;
    $glpiUser->getFromDB($userId);
}

// ---------------------------------------------------------------------------
// 5b. Sync Azure AD profile photo (runs on every login, new and existing)
// ---------------------------------------------------------------------------
(static function () use ($client, $glpiUser, $tokenData): void{
    try {
        $photoBytes = $client->getUserPhoto($tokenData['access_token']);
        if ($photoBytes === false || strlen($photoBytes) < 50) {
            Logger::info('callback.php: el usuario no tiene foto en Azure AD o no se pudo obtener.');
            return;
        }

        $userId = $glpiUser->getID();
        $filename = uniqid($userId . '_');
        $sub = substr($filename, -2); // 2-char hex subdirectory, same scheme as GLPI core
        $relPath = "{$sub}/{$filename}.jpg";
        $subDir = GLPI_PICTURE_DIR . "/{$sub}";

        if (!is_dir($subDir)) {
            mkdir($subDir, 0755, true);
        }

        $fullPath = GLPI_PICTURE_DIR . "/{$relPath}";
        file_put_contents($fullPath, $photoBytes);

        // Generate a thumbnail (_min) so GLPI can display it in listings
        $thumbPath = GLPI_PICTURE_DIR . "/{$sub}/{$filename}_min.jpg";
        Toolbox::resizePicture($fullPath, $thumbPath);

        // Remove old picture files before updating the DB field
        $oldPicture = $glpiUser->fields['picture'] ?? '';
        if (!empty($oldPicture)) {
            User::dropPictureFiles($oldPicture);
        }

        // Update only the picture column — bypass normal update hooks to avoid
        // side-effects (re-hashing password, etc.)
        global $DB;
        $DB->update('glpi_users', ['picture' => $relPath], ['id' => $userId]);

        Logger::info('callback.php: foto de perfil Azure sincronizada.', ['picture' => $relPath]);
    } catch (\Throwable $e) {
        Logger::error('callback.php: error al sincronizar foto de perfil.', ['error' => $e->getMessage()]);
    }
})();

// ---------------------------------------------------------------------------
// 6. Verify the account is active
// ---------------------------------------------------------------------------
if (empty($glpiUser->fields['is_active'])) {
    Logger::error('callback.php: cuenta desactivada.', ['login' => $login]);
    $abort("La cuenta '{$login}' está desactivada en GLPI.");
}

// ---------------------------------------------------------------------------
// 7. Initialise the GLPI session
// ---------------------------------------------------------------------------
Logger::info('callback.php: iniciando sesión GLPI.', ['login' => $login]);

$auth = new Auth();
$auth->auth_succeded = true;
$auth->extauth = 1;
$auth->user = new User();
$auth->user->getFromDB($glpiUser->getID());

Session::init($auth);

if (empty($_SESSION['glpiID'])) {
    Logger::error('callback.php: Session::init() no estableció la sesión.', ['login' => $login]);
    $abort('No se pudo iniciar la sesión GLPI. Asegúrese de que el usuario tiene un perfil asignado.');
}

Logger::info('callback.php: sesión iniciada correctamente.', ['login' => $login]);

// ---------------------------------------------------------------------------
// 8. Redirect to the dashboard (or the originally requested page)
// ---------------------------------------------------------------------------
$defaultDest = $CFG_GLPI['url_base'] . '/front/central.php';
$postRedirect = $_SESSION['azuresso_post_login_redirect'] ?? '';
unset($_SESSION['azuresso_post_login_redirect']);

// Validate the stored redirect is still a relative URL
$destination = (
    !empty($postRedirect)
    && str_starts_with($postRedirect, '/')
    && !str_starts_with($postRedirect, '//')
)
    ? $CFG_GLPI['url_base'] . $postRedirect
    : $defaultDest;

Logger::info('callback.php: redirigiendo al destino final.', ['dest' => $destination]);
// Flush session to disk before redirect so the new session ID is persisted
session_write_close();
header('Location: ' . $destination);
exit;
