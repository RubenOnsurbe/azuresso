<?php

/**
 * Hook callbacks for the Azure SSO plugin.
 *
 * This file is loaded automatically by GLPI for active plugins.
 */

if (!defined('GLPI_ROOT')) {
    die("Sorry. You can't access this file directly");
}

/**
 * Injects the "Login with Microsoft" button on the GLPI login page.
 * Registered via $PLUGIN_HOOKS['display_login']['azuresso'].
 */
function plugin_azuresso_display_login_button(): void
{
    // Do not render the button if the plugin has not been configured yet
    if (!\GlpiPlugin\Azuresso\SsoConfig::isConfigured()) {
        return;
    }

    $webDir = Plugin::getWebDir('azuresso', true);
    $url = htmlspecialchars($webDir . '/front/redirect.php', ENT_QUOTES, 'UTF-8');
    $cfg = \GlpiPlugin\Azuresso\SsoConfig::getAll();
    $label = htmlspecialchars($cfg['button_label'] ?: 'Iniciar sesión con Microsoft', ENT_QUOTES, 'UTF-8');

    echo <<<HTML
<div id="azuresso-wrapper" style="display:none;">
    <div style="display:flex;align-items:center;margin:16px 0 10px;gap:8px;">
        <div style="flex:1;height:1px;background:#dee2e6;"></div>
        <span style="font-size:12px;color:#6c757d;white-space:nowrap;text-transform:uppercase;letter-spacing:.5px;">o continúa con</span>
        <div style="flex:1;height:1px;background:#dee2e6;"></div>
    </div>
    <a href="{$url}"
       style="display:flex;align-items:center;justify-content:center;gap:10px;
              width:100%;padding:10px 16px;border:1.5px solid #d0d0d0;border-radius:6px;
              background:#fff;color:#1a1a1a;font-size:14px;font-weight:600;
              text-decoration:none;cursor:pointer;
              font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;
              transition:background .15s,box-shadow .15s;"
       onmouseover="this.style.background='#f5f5f5';this.style.boxShadow='0 2px 8px rgba(0,0,0,.1)';"
       onmouseout="this.style.background='#fff';this.style.boxShadow='none';">
        <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 21 21" aria-hidden="true">
            <rect x="1"  y="1"  width="9" height="9" fill="#f25022"/>
            <rect x="11" y="1"  width="9" height="9" fill="#7fba00"/>
            <rect x="1"  y="11" width="9" height="9" fill="#00a4ef"/>
            <rect x="11" y="11" width="9" height="9" fill="#ffb900"/>
        </svg>
        {$label}
    </a>
</div>
<script>
(function () {
    function moveButton() {
        var wrapper = document.getElementById('azuresso-wrapper');
        if (!wrapper) return;

        // Buscar el contenedor del formulario de login
        var form = document.querySelector('form[action*="login"]')
                || document.querySelector('.card-body form')
                || document.querySelector('form');

        if (form) {
            form.parentNode.insertBefore(wrapper, form.nextSibling);
            wrapper.style.display = 'block';

            // Ocultar la columna lateral donde GLPI insertó el hook originalmente
            var col = wrapper.closest('.col-auto') || wrapper.parentElement;
            if (col && col !== form.parentNode) {
                col.style.display = 'none';
            }
        } else {
            wrapper.style.display = 'block';
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', moveButton);
    } else {
        moveButton();
    }
})();
</script>
HTML;
}
