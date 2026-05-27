<?php

/**
 * Azure SSO Plugin for GLPI 11.x
 * Adds a "Login with Microsoft" button on the login page using OAuth2 / OpenID Connect.
 */

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

use Glpi\Http\Firewall;
// ---------------------------------------------------------------------------
// Plugin meta-data
// ---------------------------------------------------------------------------

function plugin_version_azuresso(): array
{
    return [
        'name' => 'Azure SSO',
        'version' => '1.0.10',
        'author' => 'RDEV',
        'license' => 'GPL-2.0-or-later',
        'homepage' => '',
        'requirements' => [
            'glpi' => [
                'min' => '11.0',
                'max' => '12.0',
            ],
            'php' => [
                'min' => '8.1',
            ],
        ],
    ];
}

// ---------------------------------------------------------------------------
// Pre-requisites check
// ---------------------------------------------------------------------------

function plugin_azuresso_check_prerequisites(): bool
{
    if (version_compare(GLPI_VERSION, '11.0', 'lt')) {
        echo 'Este plugin requiere GLPI >= 11.0';
        return false;
    }

    if (!function_exists('curl_init')) {
        echo 'Este plugin requiere la extensión PHP cURL.';
        return false;
    }

    return true;
}

function plugin_azuresso_check_config(bool $verbose = false): bool
{
    return true;
}

// ---------------------------------------------------------------------------
// Install / Uninstall
// ---------------------------------------------------------------------------

function plugin_azuresso_install(): bool
{
    global $DB;

    if (!$DB->tableExists('glpi_plugin_azuresso_profile_rules')) {
        $DB->doQuery("
            CREATE TABLE `glpi_plugin_azuresso_profile_rules` (
                `id`           int unsigned   NOT NULL AUTO_INCREMENT,
                `rule_type`    varchar(20)    NOT NULL DEFAULT 'domain',
                `rule_value`   varchar(255)   NOT NULL DEFAULT '',
                `profiles_id`  int unsigned   NOT NULL DEFAULT 1,
                `entities_id`  int unsigned   NOT NULL DEFAULT 0,
                `is_recursive` tinyint        NOT NULL DEFAULT 1,
                `priority`     int            NOT NULL DEFAULT 0,
                `extra_type`   varchar(20)    NULL DEFAULT NULL,
                `extra_value`  varchar(255)   NULL DEFAULT NULL,
                PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        ");
    }

    // Migration: add AND-condition columns for existing installs
    if (!$DB->fieldExists('glpi_plugin_azuresso_profile_rules', 'extra_type')) {
        $DB->doQuery("ALTER TABLE `glpi_plugin_azuresso_profile_rules`
            ADD COLUMN `extra_type`  varchar(20)  NULL DEFAULT NULL,
            ADD COLUMN `extra_value` varchar(255) NULL DEFAULT NULL
        ");
    }

    _azuresso_log('INFO', 'plugin_azuresso_install() ejecutado correctamente.');
    return true;
}

function plugin_azuresso_uninstall(): bool
{
    global $DB;

    try {
        $DB->delete('glpi_configs', ['context' => 'plugin:azuresso']);
        if ($DB->tableExists('glpi_plugin_azuresso_profile_rules')) {
            $DB->doQuery('DROP TABLE `glpi_plugin_azuresso_profile_rules`');
        }
        _azuresso_log('INFO', 'plugin_azuresso_uninstall(): configuración y tablas eliminadas.');
    } catch (\Throwable $e) {
        _azuresso_log('ERROR', 'plugin_azuresso_uninstall() falló: ' . $e->getMessage());
    }

    return true;
}

// ---------------------------------------------------------------------------
// Tiny bootstrap logger (usable before the autoloader is ready)
// ---------------------------------------------------------------------------

function _azuresso_log(string $level, string $message): void
{
    $logDir = defined('GLPI_LOG_DIR') && is_writable(GLPI_LOG_DIR)
        ? GLPI_LOG_DIR
        : sys_get_temp_dir();
    $logFile = $logDir . DIRECTORY_SEPARATOR . 'plugin_azuresso.log';
    $line = '[' . date('Y-m-d H:i:s') . '] [' . $level . '] ' . $message . PHP_EOL;
    @file_put_contents($logFile, $line, FILE_APPEND | LOCK_EX);
}

// ---------------------------------------------------------------------------
// Plugin initialisation — registers hooks
// ---------------------------------------------------------------------------

function plugin_init_azuresso(): void
{
    global $PLUGIN_HOOKS;

    _azuresso_log('INFO', 'plugin_init_azuresso() iniciando...');

    try {
        // Include hook callbacks (GLPI 11 does NOT auto-include hook.php)
        $hookFile = __DIR__ . '/hook.php';
        if (file_exists($hookFile)) {
            require_once $hookFile;
            _azuresso_log('INFO', 'hook.php cargado correctamente.');
        } else {
            _azuresso_log('ERROR', 'hook.php NO encontrado en: ' . $hookFile);
        }

        // Mark plugin as CSRF-aware (GLPI manages CSRF tokens for front/ pages)
        $PLUGIN_HOOKS['csrf_compliant']['azuresso'] = true;

        // Register OAuth front/ scripts as public (no authentication required) — GLPI 11 API
        $Plugin = new Plugin();
        if ($Plugin->isActivated('azuresso')) {
            Firewall::addPluginStrategyForLegacyScripts(
                'azuresso',
                '#^/front/redirect\.php#',
                Firewall::STRATEGY_NO_CHECK
            );
            Firewall::addPluginStrategyForLegacyScripts(
                'azuresso',
                '#^/front/callback\.php#',
                Firewall::STRATEGY_NO_CHECK
            );
        }

        // Inject the SSO button into the login page
        $PLUGIN_HOOKS['display_login']['azuresso'] = 'plugin_azuresso_display_login_button';

        // Point to the admin configuration page
        $PLUGIN_HOOKS['config_page']['azuresso'] = 'front/config.form.php';

        _azuresso_log('INFO', 'plugin_init_azuresso() completado. Hooks registrados.');
    } catch (\Throwable $e) {
        _azuresso_log('ERROR', 'plugin_init_azuresso() excepción: ' . $e->getMessage()
            . ' en ' . $e->getFile() . ':' . $e->getLine());
    }
}
