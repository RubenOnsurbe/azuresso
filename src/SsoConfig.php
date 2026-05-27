<?php

namespace GlpiPlugin\Azuresso;

/**
 * Reads and writes plugin configuration stored in glpi_configs (context: plugin:azuresso).
 */
class SsoConfig
{
    private const CONTEXT = 'plugin:azuresso';

    /** Default values for every configuration key. */
    private const DEFAULTS = [
        'tenant_id'        => '',
        'client_id'        => '',
        'client_secret'    => '',
        'redirect_uri'     => '',
        'auto_create_user' => '0',
        'default_profile'  => '0',
        'button_label'     => 'Iniciar sesión con Microsoft',
    ];

    /**
     * Returns the full configuration array, merging stored values over defaults.
     *
     * @return array<string, string>
     */
    public static function getAll(): array
    {
        $stored = \Config::getConfigurationValues(self::CONTEXT);
        return array_merge(self::DEFAULTS, $stored);
    }

    /**
     * Persists one or more configuration keys.
     *
     * @param array<string, string|int> $values
     */
    public static function set(array $values): void
    {
        \Config::setConfigurationValues(self::CONTEXT, $values);
    }

    /**
     * Returns true only when the four mandatory OAuth2 values are non-empty.
     */
    public static function isConfigured(): bool
    {
        $cfg = self::getAll();

        return !empty($cfg['tenant_id'])
            && !empty($cfg['client_id'])
            && !empty($cfg['client_secret'])
            && !empty($cfg['redirect_uri']);
    }
}
