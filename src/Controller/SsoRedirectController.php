<?php

namespace GlpiPlugin\Azuresso\Controller;

use Glpi\Controller\AbstractController;
use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Azuresso\Logger;
use GlpiPlugin\Azuresso\OAuthClient;
use GlpiPlugin\Azuresso\SsoConfig;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Initiates the OAuth2 / OpenID Connect flow.
 *
 * Accessible at: /plugins/azuresso/sso/redirect
 * No authentication required (STRATEGY_NO_CHECK).
 */
final class SsoRedirectController extends AbstractController
{
    #[Route('/sso/redirect', name: 'azuresso_sso_redirect', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function __invoke(Request $request): Response
    {
        global $CFG_GLPI;

        Logger::info('SsoRedirectController: solicitud recibida.');

        $loginUrl = ($CFG_GLPI['url_base'] ?? '') . '/index.php';

        if (!SsoConfig::isConfigured()) {
            Logger::error('SsoRedirectController: plugin no configurado — faltan credenciales.');
            \Session::addMessageAfterRedirect(
                'Azure SSO no está configurado. Contacte al administrador.',
                false,
                ERROR
            );
            return new RedirectResponse($loginUrl);
        }

        $session = $request->getSession();

        // Generate anti-CSRF state token
        $state = bin2hex(random_bytes(16));
        $session->set('azuresso_oauth_state', $state);
        Logger::info('SsoRedirectController: state generado y almacenado en sesión.');

        // Persist optional post-login redirect (relative paths only)
        $redirect = $request->query->get('redirect', '');
        if ($redirect !== '' && str_starts_with($redirect, '/') && !str_starts_with($redirect, '//')) {
            $session->set('azuresso_post_login_redirect', $redirect);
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
            Logger::info('SsoRedirectController: redirigiendo a Azure AD.', ['url' => $authUrl]);
            return new RedirectResponse($authUrl);
        } catch (\Throwable $e) {
            Logger::error('SsoRedirectController: excepción: ' . $e->getMessage());
            \Session::addMessageAfterRedirect('Error interno en Azure SSO. Consulte el log del plugin.', false, ERROR);
            return new RedirectResponse($loginUrl);
        }
    }
}
