<?php

namespace GlpiPlugin\Azuresso;

/**
 * Simple file logger for the Azure SSO plugin.
 *
 * Writes to:  GLPI_LOG_DIR/plugin_azuresso.log
 * Fallback:   sys_get_temp_dir()/plugin_azuresso.log
 *
 * Usage:
 *   Logger::info('Mensaje informativo');
 *   Logger::error('Algo ha fallado', ['extra' => 'dato']);
 *   Logger::debug('Valor', ['var' => $var]);
 */
class Logger
{
    private const LOG_FILENAME = 'plugin_azuresso.log';

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    public static function info(string $message, array $context = []): void
    {
        self::write('INFO', $message, $context);
    }

    public static function error(string $message, array $context = []): void
    {
        self::write('ERROR', $message, $context);
    }

    public static function debug(string $message, array $context = []): void
    {
        self::write('DEBUG', $message, $context);
    }

    // -----------------------------------------------------------------------
    // Internal
    // -----------------------------------------------------------------------

    private static function logPath(): string
    {
        if (defined('GLPI_LOG_DIR') && is_writable(GLPI_LOG_DIR)) {
            return GLPI_LOG_DIR . DIRECTORY_SEPARATOR . self::LOG_FILENAME;
        }

        // Fallback: use PHP temp directory
        return sys_get_temp_dir() . DIRECTORY_SEPARATOR . self::LOG_FILENAME;
    }

    private static function write(string $level, string $message, array $context): void
    {
        $timestamp = date('Y-m-d H:i:s');
        $ctx = empty($context) ? '' : ' | ' . json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        // Include caller file + line for faster debugging
        $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 3);
        $caller = '';
        if (isset($trace[1])) {
            $file = isset($trace[1]['file']) ? basename($trace[1]['file']) : '?';
            $line = $trace[1]['line'] ?? '?';
            $caller = " [{$file}:{$line}]";
        }

        $line = "[{$timestamp}] [{$level}]{$caller} {$message}{$ctx}" . PHP_EOL;

        // Suppress errors from file_put_contents so logging never breaks the plugin
        @file_put_contents(self::logPath(), $line, FILE_APPEND | LOCK_EX);
    }
}
