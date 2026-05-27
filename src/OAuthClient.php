<?php

namespace GlpiPlugin\Azuresso;

/**
 * Minimal OAuth2 / OpenID Connect client for Microsoft Azure AD (Entra ID).
 *
 * Handles:
 *   - Building the authorization URL
 *   - Exchanging the authorization code for tokens
 *   - Fetching the user profile from Microsoft Graph API
 *
 * No external libraries required — uses PHP's built-in cURL extension.
 */
class OAuthClient
{
    private string $tenantId;
    private string $clientId;
    private string $clientSecret;
    private string $redirectUri;

    /** Microsoft identity platform base URL. */
    private const MS_BASE = 'https://login.microsoftonline.com';

    /** Microsoft Graph "me" endpoint. */
    private const GRAPH_ME = 'https://graph.microsoft.com/v1.0/me';

    public function __construct(
        string $tenantId,
        string $clientId,
        string $clientSecret,
        string $redirectUri
    ) {
        $this->tenantId = $tenantId;
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->redirectUri = $redirectUri;
    }

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /**
     * Builds the Azure AD authorization URL to which the user is redirected.
     *
     * @param string $state  Random, opaque value used for CSRF protection.
     */
    public function getAuthorizationUrl(string $state): string
    {
        $params = http_build_query([
            'client_id' => $this->clientId,
            'response_type' => 'code',
            'redirect_uri' => $this->redirectUri,
            'response_mode' => 'query',
            'scope' => 'openid profile email User.Read GroupMember.Read.All',
            'state' => $state,
        ]);

        return self::MS_BASE . "/{$this->tenantId}/oauth2/v2.0/authorize?{$params}";
    }

    /**
     * Exchanges the authorization code for an access token.
     *
     * @param  string               $code  Code received from Azure AD callback.
     * @return array<string, mixed>        Token response (includes 'access_token').
     * @throws \RuntimeException           On HTTP or OAuth errors.
     */
    public function exchangeCodeForToken(string $code): array
    {
        $url = self::MS_BASE . "/{$this->tenantId}/oauth2/v2.0/token";
        $data = [
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'redirect_uri' => $this->redirectUri,
            'grant_type' => 'authorization_code',
            'code' => $code,
        ];

        $response = $this->httpPost($url, $data);

        if (isset($response['error'])) {
            throw new \RuntimeException(
                'Error al obtener el token: ' . ($response['error_description'] ?? $response['error'])
            );
        }

        return $response;
    }

    /**
     * Retrieves the authenticated user's profile from Microsoft Graph.
     *
     * @param  string               $accessToken
     * @return array<string, mixed>              User profile fields.
     * @throws \RuntimeException
     */
    public function getUserInfo(string $accessToken): array
    {
        return $this->httpGet(self::GRAPH_ME, $accessToken);
    }

    /**
     * Returns the display names of all Azure AD groups the authenticated user belongs to.
     *
     * Requires the delegated permission GroupMember.Read.All (or Directory.Read.All).
     *
     * @return string[]  Array of group displayNames; empty on error or missing permission.
     */
    public function getUserGroups(string $accessToken): array
    {
        try {
            $url = 'https://graph.microsoft.com/v1.0/me/memberOf?$select=displayName,id&$top=100';
            $data = $this->httpGet($url, $accessToken);
            $groups = [];
            foreach ($data['value'] ?? [] as $item) {
                if (!empty($item['displayName'])) {
                    $groups[] = $item['displayName'];
                }
            }
            return $groups;
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * Downloads the authenticated user's Azure AD profile photo (96 × 96 px).
     *
     * Requires User.Read (already in scope). Returns false if the user has no
     * photo or if the Graph API call fails for any reason.
     *
     * @return string|false  Raw JPEG bytes, or false on error / no photo.
     */
    public function getUserPhoto(string $accessToken): string|false
    {
        $url = 'https://graph.microsoft.com/v1.0/me/photos/96x96/$value';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => ["Authorization: Bearer {$accessToken}"],
            CURLOPT_TIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body === false || $httpCode !== 200) {
            return false;
        }
        return $body;
    }

    /**
     * Obtains an app-level access token using the client_credentials grant.
     * Does NOT require a logged-in user — used for admin-side Graph API calls.
     *
     * @throws \RuntimeException
     */
    public function getClientCredentialsToken(): string
    {
        $url = self::MS_BASE . "/{$this->tenantId}/oauth2/v2.0/token";
        $response = $this->httpPost($url, [
            'grant_type' => 'client_credentials',
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'scope' => 'https://graph.microsoft.com/.default',
        ]);

        if (empty($response['access_token'])) {
            throw new \RuntimeException(
                'No se pudo obtener el token de aplicacion: '
                . ($response['error_description'] ?? $response['error'] ?? 'unknown')
            );
        }

        return $response['access_token'];
    }

    /**
     * Searches Azure AD groups whose displayName starts with $query.
     * Requires the application permission Group.Read.All in the app registration.
     *
     * @return string[]  Array of group displayNames; empty on error.
     */
    public function searchGroups(string $accessToken, string $query): array
    {
        try {
            $safeQuery = str_replace("'", "''", $query);
            $url = 'https://graph.microsoft.com/v1.0/groups?'
                . '$filter=' . rawurlencode("startswith(displayName,'{$safeQuery}')")
                . '&$select=displayName&$top=20';

            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER => [
                    "Authorization: Bearer {$accessToken}",
                    'ConsistencyLevel: eventual',
                ],
                CURLOPT_TIMEOUT => 10,
                CURLOPT_SSL_VERIFYPEER => true,
            ]);
            $body = curl_exec($ch);
            $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($body === false || $httpCode !== 200) {
                return [];
            }

            $data = json_decode((string) $body, true) ?? [];
            $groups = [];
            foreach ($data['value'] ?? [] as $item) {
                if (!empty($item['displayName'])) {
                    $groups[] = $item['displayName'];
                }
            }
            return $groups;
        } catch (\Throwable) {
            return [];
        }
    }

    // -----------------------------------------------------------------------
    // HTTP helpers (cURL)
    // -----------------------------------------------------------------------

    /**
     * @param  array<string, string> $data  Form fields.
     * @return array<string, mixed>
     */
    private function httpPost(string $url, array $data): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query($data),
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
            CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        $body = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($body === false) {
            throw new \RuntimeException("cURL error en POST a {$url}: {$curlErr}");
        }

        $result = json_decode($body, true);

        if ($httpCode >= 400) {
            $desc = $result['error_description'] ?? $result['error'] ?? "HTTP {$httpCode}";
            throw new \RuntimeException("Token endpoint devolvió error: {$desc}");
        }

        return $result ?? [];
    }

    /**
     * @return array<string, mixed>
     */
    private function httpGet(string $url, string $bearerToken): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => ["Authorization: Bearer {$bearerToken}"],
            CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        $body = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($body === false) {
            throw new \RuntimeException("cURL error en GET a {$url}: {$curlErr}");
        }

        if ($httpCode !== 200) {
            throw new \RuntimeException("Microsoft Graph devolvió HTTP {$httpCode}");
        }

        return json_decode($body, true) ?? [];
    }
}
