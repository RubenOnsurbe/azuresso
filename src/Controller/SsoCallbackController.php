<?php

namespace GlpiPlugin\Azuresso\Controller;

use Auth;
use Glpi\Controller\AbstractController;
use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Azuresso\Logger;
use GlpiPlugin\Azuresso\OAuthClient;
use GlpiPlugin\Azuresso\SsoConfig;
use Profile_User;
use Session;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use User;
use UserEmail;

/**
 * OAuth2 callback — Azure AD redirects here after the user authenticates.
 *
 * Accessible at: /plugins/azuresso/sso/callback
 * No authentication required (STRATEGY_NO_CHECK).
 *
 * This is the URL that must be registered as "Redirect URI" in the Azure AD app.
 * Example: https://your-glpi.com/plugins/azuresso/sso/callback
 */
final class SsoCallbackController extends AbstractController
{
    #[Route('/sso/callback', name: 'azuresso_sso_callback', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function __invoke(Request $request): Response
    {
        global $CFG_GLPI;

        Logger::info('SsoCallbackController: solicitud recibida.', [
            'has_code' => $request->query->has('code'),
            'has_state' => $request->query->has('state'),
            'has_error' => $request->query->has('error'),
        ]);

        $session = $request->getSession();
        $loginUrl = ($CFG_GLPI['url_base'] ?? '') . '/index.php';

        // Abort helper — logs, queues a flash message and redirects to login
        $abort = function (string $message) use ($loginUrl): RedirectResponse {
            Logger::error('SsoCallbackController [ABORT]: ' . $message);
            Session::addMessageAfterRedirect(
                htmlspecialchars($message, ENT_QUOTES, 'UTF-8'),
                false,
                ERROR
            );
            return new RedirectResponse($loginUrl);
        };

        // -------------------------------------------------------------------
        // 1. Validate state (anti-CSRF)
        // -------------------------------------------------------------------
        $receivedState = $request->query->get('state', '');
        $storedState = $session->get('azuresso_oauth_state', '');
        $session->remove('azuresso_oauth_state');

        if (empty($receivedState) || empty($storedState) || !hash_equals($storedState, $receivedState)) {
            Logger::error('SsoCallbackController: state inválido.', [
                'received_empty' => empty($receivedState),
                'stored_empty' => empty($storedState),
            ]);
            return $abort('Error de seguridad SSO: el parámetro "state" no es válido. Intente de nuevo.');
        }

        Logger::info('SsoCallbackController: state validado correctamente.');

        // -------------------------------------------------------------------
        // 2. Check for errors returned by Azure AD
        // -------------------------------------------------------------------
        if ($request->query->has('error')) {
            $desc = $request->query->get('error_description') ?: $request->query->get('error');
            return $abort("Azure AD devolvió un error: {$desc}");
        }

        if (!$request->query->has('code')) {
            return $abort('No se recibió el código de autorización de Azure AD.');
        }

        // -------------------------------------------------------------------
        // 3. Exchange authorization code → access token → user profile
        // -------------------------------------------------------------------
        $cfg = SsoConfig::getAll();
        Logger::info('SsoCallbackController: intercambiando código por token...');

        try {
            $client = new OAuthClient(
                $cfg['tenant_id'],
                $cfg['client_id'],
                $cfg['client_secret'],
                $cfg['redirect_uri']
            );
            $tokenData = $client->exchangeCodeForToken($request->query->get('code'));
            $userInfo = $client->getUserInfo($tokenData['access_token']);

            Logger::info('SsoCallbackController: perfil de usuario obtenido.', [
                'upn' => $userInfo['userPrincipalName'] ?? '(vacío)',
                'mail' => $userInfo['mail'] ?? '(vacío)',
            ]);
        } catch (\RuntimeException $e) {
            return $abort('Error durante la autenticación SSO: ' . $e->getMessage());
        }

        // -------------------------------------------------------------------
        // 4. Normalise user data from Microsoft Graph
        // -------------------------------------------------------------------
        $email = strtolower(trim($userInfo['mail'] ?? $userInfo['userPrincipalName'] ?? ''));
        $upn = strtolower(trim($userInfo['userPrincipalName'] ?? ''));
        $firstname = trim($userInfo['givenName'] ?? '');
        $realname = trim($userInfo['surname'] ?? '');
        $login = $upn ?: $email;

        if (empty($login)) {
            return $abort('No se pudo determinar el nombre de usuario desde Microsoft Graph.');
        }

        // -------------------------------------------------------------------
        // 5. Find or optionally create the GLPI user
        // -------------------------------------------------------------------
        $glpiUser = new User();
        $found = false;

        if ($glpiUser->getFromDBbyName($login)) {
            $found = true;
            Logger::info('SsoCallbackController: usuario encontrado por nombre de login.');
        }

        if (!$found && !empty($email)) {
            $rows = $glpiUser->find(['name' => $email], [], 1);
            if (!empty($rows)) {
                $glpiUser->getFromDB(array_key_first($rows));
                $found = true;
                Logger::info('SsoCallbackController: usuario encontrado por email.');
            }
        }

        if (!$found) {
            if ($cfg['auto_create_user'] !== '1') {
                Logger::error('SsoCallbackController: usuario no existe y auto-creación desactivada.', ['login' => $login]);
                return $abort(
                    "El usuario '{$login}' no existe en GLPI. "
                    . 'Active la creación automática en la configuración del plugin o cree el usuario manualmente.'
                );
            }

            Logger::info('SsoCallbackController: creando nuevo usuario en GLPI.', ['login' => $login]);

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
                Logger::error('SsoCallbackController: fallo al crear el usuario.', ['login' => $login]);
                return $abort('No se pudo crear el usuario en GLPI. Compruebe los registros del servidor.');
            }

            Logger::info('SsoCallbackController: usuario creado.', ['users_id' => $userId]);

            if (!empty($email)) {
                (new UserEmail())->add(['users_id' => $userId, 'is_default' => 1, 'email' => $email]);
            }

            $profileId = (int) $cfg['default_profile'];
            if ($profileId > 0) {
                (new Profile_User())->add([
                    'users_id' => $userId,
                    'profiles_id' => $profileId,
                    'entities_id' => 0,
                    'is_recursive' => 1,
                ]);
                Logger::info('SsoCallbackController: perfil asignado.', ['profiles_id' => $profileId]);
            }

            $glpiUser = $newUser;
            $glpiUser->getFromDB($userId);
        }

        // -------------------------------------------------------------------
        // 6. Ensure the account is active
        // -------------------------------------------------------------------
        if (empty($glpiUser->fields['is_active'])) {
            Logger::error('SsoCallbackController: cuenta desactivada.', ['login' => $login]);
            return $abort("La cuenta '{$login}' está desactivada en GLPI.");
        }

        // -------------------------------------------------------------------
        // 7. Initialise the GLPI session
        // -------------------------------------------------------------------
        Logger::info('SsoCallbackController: iniciando sesión GLPI.', ['login' => $login]);

        $glpiUser->fields['authtype'] = Auth::EXTERNAL;
        $glpiUser->fields['auths_id'] = 0;

        $auth = new Auth();
        $auth->user = $glpiUser;
        $auth->auth_type = Auth::EXTERNAL;

        Session::init($auth);

        Logger::info('SsoCallbackController: sesión iniciada correctamente.', ['login' => $login]);

        // -------------------------------------------------------------------
        // 8. Redirect to dashboard (or the originally requested page)
        // -------------------------------------------------------------------
        $postRedirect = $session->get('azuresso_post_login_redirect', '');
        $session->remove('azuresso_post_login_redirect');

        $destination = (
            !empty($postRedirect)
            && str_starts_with($postRedirect, '/')
            && !str_starts_with($postRedirect, '//')
        )
            ? ($CFG_GLPI['url_base'] ?? '') . $postRedirect
            : ($CFG_GLPI['url_base'] ?? '') . '/front/central.php';

        Logger::info('SsoCallbackController: redirigiendo al destino final.', ['dest' => $destination]);

        return new RedirectResponse($destination);
    }
}
