<?php

/**
 * front/config.form.php
 * Administration page — Azure SSO plugin configuration.
 */

include(dirname(__DIR__, 3) . '/inc/includes.php');

use GlpiPlugin\Azuresso\SsoConfig;
use GlpiPlugin\Azuresso\ProfileRule;

Session::checkRight('config', UPDATE);

$webDir = Plugin::getWebDir('azuresso', true);
$selfUrl = $webDir . '/front/config.form.php';
$activeTab = $_GET['tab'] ?? 'azure';

// -----------------------------------------------------------------------
// Handle: save Azure config
// -----------------------------------------------------------------------
if (isset($_POST['update_azuresso'])) {
    SsoConfig::set([
        'tenant_id' => trim($_POST['tenant_id'] ?? ''),
        'client_id' => trim($_POST['client_id'] ?? ''),
        'client_secret' => trim($_POST['client_secret'] ?? ''),
        'redirect_uri' => trim($_POST['redirect_uri'] ?? ''),
        'button_label' => trim($_POST['button_label'] ?? 'Iniciar sesion con Microsoft'),
        'auto_create_user' => isset($_POST['auto_create_user']) ? '1' : '0',
        'default_profile' => (string) (int) ($_POST['default_profile'] ?? 0),
    ]);
    Session::addMessageAfterRedirect('Configuracion de Azure SSO guardada correctamente.', true, INFO);
    Html::redirect($selfUrl . '?tab=azure');
    exit;
}

// -----------------------------------------------------------------------
// Handle: test connection
// -----------------------------------------------------------------------
if (isset($_POST['test_azuresso'])) {
    $tenantId = trim($_POST['tenant_id'] ?? '');
    $clientId = trim($_POST['client_id'] ?? '');
    $clientSecret = trim($_POST['client_secret'] ?? '');
    $redirectUri = trim($_POST['redirect_uri'] ?? '');

    if (empty($tenantId) || empty($clientId) || empty($clientSecret)) {
        Session::addMessageAfterRedirect(
            'Rellena Tenant ID, Client ID y Client Secret antes de probar la conexion.',
            true,
            WARNING
        );
        Html::redirect($selfUrl . '?tab=azure');
        exit;
    }

    $tokenUrl = 'https://login.microsoftonline.com/' . urlencode($tenantId) . '/oauth2/v2.0/token';
    $ch = curl_init($tokenUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query([
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
            'scope' => 'https://graph.microsoft.com/.default',
        ]),
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
    ]);
    $body = curl_exec($ch);
    $errno = curl_errno($ch);
    $curlErr = curl_error($ch);
    curl_close($ch);

    if ($errno !== 0 || $body === false) {
        Session::addMessageAfterRedirect('Error de red: ' . htmlspecialchars($curlErr), true, ERROR);
        Html::redirect($selfUrl . '?tab=azure');
        exit;
    }

    $json = json_decode((string) $body, true);
    $credOk = !empty($json['access_token']);

    if (!$credOk) {
        $errCode = $json['error'] ?? 'unknown';
        $errDesc = $json['error_description'] ?? (string) $body;
        Session::addMessageAfterRedirect(
            'Azure AD rechazo las credenciales. Error: '
            . htmlspecialchars($errCode) . ' - ' . htmlspecialchars($errDesc),
            true,
            ERROR
        );
        Html::redirect($selfUrl . '?tab=azure');
        exit;
    }

    Session::addMessageAfterRedirect('Credenciales correctas.', true, INFO);

    if (!empty($redirectUri)) {
        $authUrl = 'https://login.microsoftonline.com/' . urlencode($tenantId)
            . '/oauth2/v2.0/authorize?' . http_build_query([
                'client_id' => $clientId,
                'redirect_uri' => $redirectUri,
                'response_type' => 'code',
                'scope' => 'openid',
                'state' => 'testonly',
            ]);
        $ch2 = curl_init($authUrl);
        curl_setopt_array($ch2, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body2 = (string) curl_exec($ch2);
        $httpStatus = (int) curl_getinfo($ch2, CURLINFO_HTTP_CODE);
        curl_close($ch2);

        if (str_contains($body2, 'AADSTS50011')) {
            Session::addMessageAfterRedirect(
                'Redirect URI ' . htmlspecialchars($redirectUri)
                . ' NO esta registrada en la app de Azure (AADSTS50011).',
                true,
                ERROR
            );
        } elseif ($httpStatus === 302 || str_contains($body2, 'microsoftonline')) {
            Session::addMessageAfterRedirect('Redirect URI aceptada por Azure AD.', true, INFO);
        } else {
            Session::addMessageAfterRedirect(
                'Respuesta inesperada al verificar Redirect URI (HTTP ' . $httpStatus . ').',
                true,
                WARNING
            );
        }
    }

    Html::redirect($selfUrl . '?tab=azure');
    exit;
}

// -----------------------------------------------------------------------
// Handle: add profile rule
// -----------------------------------------------------------------------
if (isset($_POST['add_rule'])) {
    $type = $_POST['rule_type'] ?? 'domain';
    $value = trim($_POST['rule_value'] ?? '');
    $profileId = (int) ($_POST['rule_profile'] ?? 0);
    $entityId = (int) ($_POST['rule_entity'] ?? 0);
    $recursive = isset($_POST['rule_recursive']) ? 1 : 0;
    $priority = (int) ($_POST['rule_priority'] ?? 0);
    $extraType = $_POST['extra_type'] ?? '';
    $extraValue = trim($_POST['extra_value'] ?? '');

    if ($value === '' || $profileId <= 0) {
        Session::addMessageAfterRedirect('El valor y el perfil son obligatorios.', true, WARNING);
    } else {
        ProfileRule::add($type, $value, $profileId, $entityId, $recursive, $priority, $extraType, $extraValue);
        Session::addMessageAfterRedirect('Regla anadida correctamente.', true, INFO);
    }
    Html::redirect($selfUrl . '?tab=profiles');
    exit;
}

// -----------------------------------------------------------------------
// Handle: delete profile rule
// -----------------------------------------------------------------------
if (isset($_POST['delete_rule'])) {
    $id = (int) ($_POST['rule_id'] ?? 0);
    if ($id > 0) {
        ProfileRule::delete($id);
        Session::addMessageAfterRedirect('Regla eliminada.', true, INFO);
    }
    Html::redirect($selfUrl . '?tab=profiles');
    exit;
}

// -----------------------------------------------------------------------
// Handle: update profile rule
// -----------------------------------------------------------------------
if (isset($_POST['update_rule'])) {
    $id         = (int) ($_POST['rule_id']      ?? 0);
    $type       = $_POST['rule_type']           ?? 'domain';
    $value      = trim($_POST['rule_value']     ?? '');
    $profileId  = (int) ($_POST['rule_profile'] ?? 0);
    $entityId   = (int) ($_POST['rule_entity']  ?? 0);
    $recursive  = isset($_POST['rule_recursive']) ? 1 : 0;
    $priority   = (int) ($_POST['rule_priority'] ?? 0);
    $extraType  = $_POST['extra_type']          ?? '';
    $extraValue = trim($_POST['extra_value']    ?? '');

    if ($id <= 0 || $value === '' || $profileId <= 0) {
        Session::addMessageAfterRedirect('Datos de regla no validos.', true, WARNING);
    } else {
        ProfileRule::update($id, $type, $value, $profileId, $entityId, $recursive, $priority, $extraType, $extraValue);
        Session::addMessageAfterRedirect('Regla actualizada correctamente.', true, INFO);
    }
    Html::redirect($selfUrl . '?tab=profiles');
    exit;
}

// -----------------------------------------------------------------------
// Load data
// -----------------------------------------------------------------------
$cfg = SsoConfig::getAll();
$profileObj = new Profile();
$profileList = $profileObj->find([], 'name');
$entityObj = new Entity();
$entityList = $entityObj->find([], 'completename');
$rules = ProfileRule::getAll();
$ajaxGroupsUrl       = Plugin::getWebDir('azuresso', true) . '/front/ajax_groups.php';
$ajaxPermissionsUrl  = Plugin::getWebDir('azuresso', true) . '/front/ajax_permissions.php';

$suggestedCallback = rtrim($CFG_GLPI['url_base'] ?? '', '/')
    . '/plugins/azuresso/front/callback.php';

Html::header('Azure SSO', $selfUrl, 'config');

$msLogo = '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 21 21" aria-hidden="true">'
    . '<rect x="1" y="1" width="9" height="9" fill="#f25022"/>'
    . '<rect x="11" y="1" width="9" height="9" fill="#7fba00"/>'
    . '<rect x="1" y="11" width="9" height="9" fill="#00a4ef"/>'
    . '<rect x="11" y="11" width="9" height="9" fill="#ffb900"/>'
    . '</svg>';

?>
<div class="container-fluid">
    <div class="row justify-content-center mt-3">
        <div class="col-xl-8 col-lg-10 col-md-12">

            <div class="d-flex align-items-center gap-2 mb-3">
                <?= $msLogo ?>
                <h2 class="mb-0 fs-5 fw-semibold">Azure SSO</h2>
            </div>

            <ul class="nav nav-tabs mb-0">
                <li class="nav-item">
                    <a class="nav-link <?= $activeTab === 'azure' ? 'active' : '' ?>"
                        href="<?= htmlspecialchars($selfUrl . '?tab=azure', ENT_QUOTES) ?>">
                        <i class="ti ti-settings me-1"></i>Configuracion Azure
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activeTab === 'profiles' ? 'active' : '' ?>"
                        href="<?= htmlspecialchars($selfUrl . '?tab=profiles', ENT_QUOTES) ?>">
                        <i class="ti ti-shield-check me-1"></i>Asignacion de perfiles
                        <?php if (count($rules)): ?>
                            <span class="badge bg-primary ms-1"><?= count($rules) ?></span>
                        <?php endif; ?>
                    </a>
                </li>
            </ul>

            <div class="card shadow-sm" style="border-top-left-radius:0;border-top-right-radius:0;">
                <div class="card-body">

                    <?php if ($activeTab === 'azure'): ?>
                        <!-- TAB 1: Azure configuration =========================================== -->
                        <form method="POST" action="<?= htmlspecialchars($selfUrl, ENT_QUOTES) ?>" autocomplete="off">
                            <?= Html::hidden('_glpi_csrf_token', ['value' => Session::getNewCSRFToken()]) ?>

                            <h6 class="fw-semibold border-bottom pb-2 mb-3">Credenciales de Azure AD (Entra ID)</h6>

                            <div class="mb-3">
                                <label for="tenant_id" class="form-label fw-semibold">
                                    Tenant ID <span class="text-danger">*</span>
                                </label>
                                <input type="text" id="tenant_id" name="tenant_id" class="form-control font-monospace"
                                    value="<?= htmlspecialchars($cfg['tenant_id'], ENT_QUOTES) ?>"
                                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" spellcheck="false" required>
                                <div class="form-text">Azure Portal &rarr; Azure Active Directory &rarr; Informacion
                                    general.</div>
                            </div>

                            <div class="mb-3">
                                <label for="client_id" class="form-label fw-semibold">
                                    Client ID (Application ID) <span class="text-danger">*</span>
                                </label>
                                <input type="text" id="client_id" name="client_id" class="form-control font-monospace"
                                    value="<?= htmlspecialchars($cfg['client_id'], ENT_QUOTES) ?>"
                                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" spellcheck="false" required>
                            </div>

                            <div class="mb-3">
                                <label for="client_secret" class="form-label fw-semibold">
                                    Client Secret <span class="text-danger">*</span>
                                </label>
                                <input type="password" id="client_secret" name="client_secret" class="form-control"
                                    value="<?= htmlspecialchars($cfg['client_secret'], ENT_QUOTES) ?>"
                                    autocomplete="new-password" required>
                                <div class="form-text">Registros de aplicaciones &rarr; tu app &rarr; Certificados y
                                    secretos.</div>
                            </div>

                            <div class="mb-4">
                                <label for="redirect_uri" class="form-label fw-semibold">
                                    Redirect URI <span class="text-danger">*</span>
                                </label>
                                <input type="url" id="redirect_uri" name="redirect_uri" class="form-control font-monospace"
                                    value="<?= htmlspecialchars($cfg['redirect_uri'], ENT_QUOTES) ?>"
                                    placeholder="<?= htmlspecialchars($suggestedCallback, ENT_QUOTES) ?>" spellcheck="false"
                                    required>
                                <div class="form-text">
                                    Debe coincidir exactamente con el URI registrado en Azure AD.<br>
                                    Valor sugerido: <code><?= htmlspecialchars($suggestedCallback, ENT_QUOTES) ?></code>
                                </div>
                            </div>

                            <h6 class="fw-semibold border-bottom pb-2 mb-3 mt-4">Comportamiento</h6>

                            <div class="mb-3">
                                <label for="button_label" class="form-label fw-semibold">Texto del boton SSO</label>
                                <input type="text" id="button_label" name="button_label" class="form-control"
                                    value="<?= htmlspecialchars($cfg['button_label'], ENT_QUOTES) ?>">
                            </div>

                            <div class="mb-3 form-check form-switch">
                                <input type="checkbox" id="auto_create_user" name="auto_create_user"
                                    class="form-check-input" role="switch" <?= $cfg['auto_create_user'] === '1' ? 'checked' : '' ?>>
                                <label class="form-check-label" for="auto_create_user">
                                    Crear usuario automaticamente si no existe en GLPI
                                </label>
                            </div>

                            <div class="mb-4">
                                <label for="default_profile" class="form-label fw-semibold">
                                    Perfil por defecto (si no hay regla que coincida)
                                </label>
                                <select id="default_profile" name="default_profile" class="form-select">
                                    <option value="0">Ninguno</option>
                                    <?php foreach ($profileList as $pid => $profile): ?>
                                        <option value="<?= (int) $pid ?>" <?= ((int) $cfg['default_profile'] === $pid) ? 'selected' : '' ?>>
                                            <?= htmlspecialchars($profile['name'], ENT_QUOTES) ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                                <div class="form-text">
                                    Se usa cuando ninguna regla de "Asignacion de perfiles" coincide con el usuario.
                                </div>
                            </div>

                            <div class="d-flex gap-2 flex-wrap">
                                <button type="submit" name="update_azuresso" class="btn btn-primary">
                                    <i class="ti ti-device-floppy me-1"></i>Guardar
                                </button>
                                <button type="submit" name="test_azuresso" class="btn btn-outline-info">
                                    <i class="ti ti-plug me-1"></i>Probar conexion
                                </button>
                                <a href="<?= htmlspecialchars($CFG_GLPI['url_base'] . '/front/plugin.php', ENT_QUOTES) ?>"
                                    class="btn btn-outline-secondary">Cancelar</a>
                            </div>
                        </form>

                        <!-- ============================================================
                             Permissions status panel
                        ============================================================ -->
                        <hr class="mt-4 mb-3">
                        <div class="d-flex align-items-center justify-content-between mb-2">
                            <h6 class="fw-semibold mb-0">
                                <i class="ti ti-shield-check me-1"></i>Estado de permisos en Azure AD
                            </h6>
                            <small class="text-muted" id="az_perm_ts"></small>
                        </div>
                        <div id="az_perm_grid" class="row g-2">
                            <div class="col-12 text-muted py-2" id="az_perm_loading">
                                <span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>Comprobando permisos&hellip;
                            </div>
                        </div>

                        <script>
                            (function () {
                                var PERM_URL    = <?= json_encode($ajaxPermissionsUrl) ?>;
                                var INTERVAL_MS = 10000;
                                var permTimer   = null;

                                function dot(ok) {
                                    if (ok === null || ok === undefined) {
                                        return '<span style="color:#aaa;font-size:1.1em">&#11044;</span>';
                                    }
                                    return ok
                                        ? '<span style="color:#198754;font-size:1.1em" title="OK">&#11044;</span>'
                                        : '<span style="color:#dc3545;font-size:1.1em" title="Sin acceso">&#11044;</span>';
                                }

                                function renderPerms(items) {
                                    var grid = document.getElementById('az_perm_grid');
                                    if (!grid) return;
                                    if (!items || !items.length) {
                                        grid.innerHTML = '<div class="col-12 text-muted">Sin resultados.</div>';
                                        return;
                                    }
                                    var html = '';
                                    items.forEach(function (item) {
                                        var borderColor = (item.ok === true) ? '#198754' : (item.ok === false ? '#dc3545' : '#aaa');
                                        html += '<div class="col-xl-4 col-md-6">'
                                            + '<div class="d-flex align-items-start gap-2 p-2 rounded border" '
                                            + 'style="border-color:' + borderColor + '!important;font-size:.85rem;">'
                                            + '<div style="margin-top:1px;flex-shrink:0">' + dot(item.ok) + '</div>'
                                            + '<div>'
                                            + '<div class="fw-semibold lh-sm">' + item.label + '</div>'
                                            + '<div class="text-muted" style="font-size:.78rem;">' + item.msg + '</div>'
                                            + '</div></div></div>';
                                    });
                                    grid.innerHTML = html;
                                    var ts = document.getElementById('az_perm_ts');
                                    if (ts) {
                                        ts.textContent = 'Actualizado: ' + new Date().toLocaleTimeString();
                                    }
                                }

                                function checkPerms() {
                                    fetch(PERM_URL, { credentials: 'same-origin' })
                                        .then(function (r) { return r.json(); })
                                        .then(function (data) { renderPerms(data); })
                                        .catch(function () {
                                            var grid = document.getElementById('az_perm_grid');
                                            if (grid) {
                                                grid.innerHTML = '<div class="col-12 text-danger">'
                                                    + '<i class="ti ti-alert-circle me-1"></i>Error al comprobar permisos.'
                                                    + '</div>';
                                            }
                                        });
                                }

                                document.addEventListener('DOMContentLoaded', function () {
                                    checkPerms();
                                    permTimer = setInterval(checkPerms, INTERVAL_MS);
                                });
                            })();
                        </script>

                    <?php else: ?>
                        <!-- TAB 2: Profile assignment rules ====================================== -->

                        <p class="text-muted mb-3" style="font-size:.9rem;">
                            Las reglas se evaluan <strong>en orden de prioridad</strong> (numero menor = primera).
                            La primera que coincida asigna el perfil al usuario.<br>
                            Si ninguna coincide se aplica el <strong>perfil por defecto</strong> definido en la pestana
                            <em>Configuracion Azure</em>.
                        </p>

                        <?php if (empty($rules)): ?>
                            <div class="alert alert-info py-2">No hay reglas definidas todavia.</div>
                        <?php else: ?>
                            <div class="table-responsive mb-4">
                                <table class="table table-bordered table-hover table-sm align-middle">
                                    <thead class="table-light">
                                        <tr>
                                            <th style="width:60px">Prio.</th>
                                            <th style="width:115px">Tipo</th>
                                            <th>Condicion principal</th>
                                            <th style="width:80px" class="text-center">Y ademas</th>
                                            <th>Segunda condicion</th>
                                            <th>Perfil GLPI</th>
                                            <th>Entidad</th>
                                            <th style="width:75px" class="text-center">Recur.</th>
                                            <th style="width:60px"></th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php foreach ($rules as $rule):
                                            $profName = $profileList[$rule['profiles_id']]['name'] ?? '(eliminado)';
                                            $entName = ($rule['entities_id'] == 0)
                                                ? 'Raiz'
                                                : ($entityList[$rule['entities_id']]['completename'] ?? '(eliminada)');
                                            $badge = $rule['rule_type'] === ProfileRule::TYPE_DOMAIN
                                                ? '<span class="badge bg-info text-dark">Dominio</span>'
                                                : '<span class="badge bg-warning text-dark">Grupo Azure</span>';
                                            $extraType = $rule['extra_type'] ?? '';
                                            $extraValue = $rule['extra_value'] ?? '';
                                            $hasExtra = $extraType !== '' && $extraType !== null && $extraValue !== '' && $extraValue !== null;
                                            if ($hasExtra) {
                                                $extraBadge = $extraType === ProfileRule::TYPE_DOMAIN
                                                    ? '<span class="badge bg-info text-dark">Dominio</span>'
                                                    : '<span class="badge bg-warning text-dark">Grupo Azure</span>';
                                                $extraDisplay = $extraType === ProfileRule::TYPE_DOMAIN
                                                    ? '<code>@' . htmlspecialchars($extraValue, ENT_QUOTES) . '</code>'
                                                    : htmlspecialchars($extraValue, ENT_QUOTES);
                                            }
                                            ?>
                                            <tr>
                                                <td class="text-center"><?= (int) $rule['priority'] ?></td>
                                                <td><?= $badge ?></td>
                                                <td>
                                                    <?php if ($rule['rule_type'] === ProfileRule::TYPE_DOMAIN): ?>
                                                        <code>@<?= htmlspecialchars($rule['rule_value'], ENT_QUOTES) ?></code>
                                                    <?php else: ?>
                                                        <?= htmlspecialchars($rule['rule_value'], ENT_QUOTES) ?>
                                                    <?php endif; ?>
                                                </td>
                                                <td class="text-center">
                                                    <?php if ($hasExtra): ?>
                                                        <i class="ti ti-circle-check text-success" title="Condicion AND activa"></i>
                                                    <?php else: ?>
                                                        <span class="text-muted">&mdash;</span>
                                                    <?php endif; ?>
                                                </td>
                                                <td>
                                                    <?php if ($hasExtra): ?>
                                                        <?= $extraBadge ?>                 <?= $extraDisplay ?>
                                                    <?php else: ?>
                                                        <span class="text-muted" style="font-size:.8rem">Sin segunda condicion</span>
                                                    <?php endif; ?>
                                                </td>
                                                <td><?= htmlspecialchars($profName, ENT_QUOTES) ?></td>
                                                <td><?= htmlspecialchars($entName, ENT_QUOTES) ?></td>
                                                <td class="text-center">
                                                    <?= $rule['is_recursive'] ? '<i class="ti ti-check text-success"></i>' : '' ?>
                                                </td>
                                                <td class="text-center">
                                                    <div class="d-flex gap-1 justify-content-center">
                                                        <button type="button"
                                                            class="btn btn-sm btn-outline-primary"
                                                            title="Editar"
                                                            data-bs-toggle="modal"
                                                            data-bs-target="#editRuleModal"
                                                            data-id="<?= (int) $rule['id'] ?>"
                                                            data-type="<?= htmlspecialchars($rule['rule_type'], ENT_QUOTES) ?>"
                                                            data-value="<?= htmlspecialchars($rule['rule_value'], ENT_QUOTES) ?>"
                                                            data-profile="<?= (int) $rule['profiles_id'] ?>"
                                                            data-entity="<?= (int) $rule['entities_id'] ?>"
                                                            data-recursive="<?= (int) $rule['is_recursive'] ?>"
                                                            data-priority="<?= (int) $rule['priority'] ?>"
                                                            data-extratype="<?= htmlspecialchars($rule['extra_type'] ?? '', ENT_QUOTES) ?>"
                                                            data-extravalue="<?= htmlspecialchars($rule['extra_value'] ?? '', ENT_QUOTES) ?>">
                                                            <i class="ti ti-pencil"></i>
                                                        </button>
                                                        <form method="POST"
                                                            action="<?= htmlspecialchars($selfUrl . '?tab=profiles', ENT_QUOTES) ?>"
                                                            onsubmit="return confirm('Eliminar esta regla?');" style="display:inline;">
                                                            <?= Html::hidden('_glpi_csrf_token', ['value' => Session::getNewCSRFToken()]) ?>
                                                            <input type="hidden" name="rule_id" value="<?= (int) $rule['id'] ?>">
                                                            <button type="submit" name="delete_rule"
                                                                class="btn btn-sm btn-outline-danger" title="Eliminar">
                                                                <i class="ti ti-trash"></i>
                                                            </button>
                                                        </form>
                                                    </div>
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>

                        <!-- Add rule form -->
                        <div class="card bg-light border mt-2">
                            <div class="card-header fw-semibold py-2 px-3">
                                <i class="ti ti-plus me-1"></i>Nueva regla
                            </div>
                            <div class="card-body">
                                <form method="POST" action="<?= htmlspecialchars($selfUrl . '?tab=profiles', ENT_QUOTES) ?>"
                                    autocomplete="off">
                                    <?= Html::hidden('_glpi_csrf_token', ['value' => Session::getNewCSRFToken()]) ?>

                                    <div class="row g-3">

                                        <div class="col-md-3">
                                            <label class="form-label fw-semibold">Tipo</label>
                                            <select name="rule_type" id="rule_type_sel" class="form-select"
                                                onchange="updateHint(this.value)">
                                                <option value="domain">Dominio de email</option>
                                                <option value="group">Grupo de Azure AD</option>
                                            </select>
                                        </div>

                                        <div class="col-md-4">
                                            <label class="form-label fw-semibold">Valor <span
                                                    class="text-danger">*</span></label>
                                            <div class="position-relative">
                                                <input type="text" name="rule_value" class="form-control" id="rule_value_input"
                                                    placeholder="empresa.es" required autocomplete="off">
                                                <div id="az_drop_new_primary" class="az-ac-dropdown"></div>
                                            </div>
                                            <div class="form-text" id="rule_value_hint">
                                                Dominio sin @ (ej: empresa.es). Todos los usuarios con ese dominio recibiran
                                                este perfil.
                                            </div>
                                        </div>

                                        <div class="col-md-3">
                                            <label class="form-label fw-semibold">Perfil GLPI <span
                                                    class="text-danger">*</span></label>
                                            <select name="rule_profile" class="form-select" required>
                                                <option value="0">Seleccionar...</option>
                                                <?php foreach ($profileList as $pid => $profile): ?>
                                                    <option value="<?= (int) $pid ?>">
                                                        <?= htmlspecialchars($profile['name'], ENT_QUOTES) ?>
                                                    </option>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>

                                        <div class="col-md-2">
                                            <label class="form-label fw-semibold">Prioridad</label>
                                            <input type="number" name="rule_priority" class="form-control" value="0" min="0"
                                                max="999">
                                            <div class="form-text">Menor numero = primero</div>
                                        </div>

                                        <div class="col-12">
                                            <hr class="my-1">
                                            <div class="d-flex align-items-center gap-2 mb-2">
                                                <span class="badge bg-secondary">Y ademas (AND)</span>
                                                <small class="text-muted">Condicion secundaria opcional &mdash; ambas deben
                                                    cumplirse para que la regla se aplique</small>
                                            </div>
                                            <div class="row g-3">
                                                <div class="col-md-3">
                                                    <label class="form-label fw-semibold">Tipo (segunda condicion)</label>
                                                    <select name="extra_type" id="extra_type_sel" class="form-select"
                                                        onchange="updateExtraHint(this.value)">
                                                        <option value="">Sin segunda condicion</option>
                                                        <option value="domain">Dominio de email</option>
                                                        <option value="group">Grupo de Azure AD</option>
                                                    </select>
                                                </div>
                                                <div class="col-md-4">
                                                    <label class="form-label fw-semibold">Valor (segunda condicion)</label>
                                                    <div class="position-relative">
                                                        <input type="text" name="extra_value" class="form-control"
                                                            id="extra_value_input" placeholder="Solo si se elige tipo" autocomplete="off">
                                                        <div id="az_drop_new_extra" class="az-ac-dropdown"></div>
                                                    </div>
                                                    <div class="form-text" id="extra_value_hint">Selecciona primero el tipo
                                                        de segunda condicion.</div>
                                                </div>
                                            </div>
                                        </div>

                                        <div class="col-md-5">
                                            <label class="form-label fw-semibold">Entidad</label>
                                            <select name="rule_entity" class="form-select">
                                                <option value="0">Entidad raiz</option>
                                                <?php foreach ($entityList as $eid => $entity): ?>
                                                    <option value="<?= (int) $eid ?>">
                                                        <?= htmlspecialchars($entity['completename'], ENT_QUOTES) ?>
                                                    </option>
                                                <?php endforeach; ?>
                                            </select>
                                        </div>

                                        <div class="col-md-3 d-flex align-items-end pb-2">
                                            <div class="form-check form-switch">
                                                <input type="checkbox" name="rule_recursive" id="rule_recursive_chk"
                                                    class="form-check-input" role="switch" checked>
                                                <label class="form-check-label" for="rule_recursive_chk">Recursivo</label>
                                            </div>
                                        </div>

                                        <div class="col-12 mt-1">
                                            <button type="submit" name="add_rule" class="btn btn-success">
                                                <i class="ti ti-plus me-1"></i>Anadir regla
                                            </button>
                                        </div>
                                    </div>
                                </form>
                            </div>
                        </div>

                        <style>
                            .az-ac-dropdown {
                                display: none;
                                position: absolute;
                                z-index: 1055;
                                width: 100%;
                                background: #fff;
                                border: 1px solid #ced4da;
                                border-top: none;
                                border-radius: 0 0 .375rem .375rem;
                                max-height: 220px;
                                overflow-y: auto;
                                box-shadow: 0 6px 16px rgba(0,0,0,.12);
                            }
                            .az-ac-item {
                                padding: .38rem .75rem;
                                cursor: pointer;
                                font-size: .875rem;
                                white-space: nowrap;
                                overflow: hidden;
                                text-overflow: ellipsis;
                            }
                            .az-ac-item:hover, .az-ac-item.az-active {
                                background: #e9ecef;
                            }
                        </style>
                        <script>
                            var azGroupsUrl = <?= json_encode($ajaxGroupsUrl) ?>;

                            function initGroupAC(inputId, typeSelectId, dropId) {
                                var input      = document.getElementById(inputId);
                                var typeSelect = document.getElementById(typeSelectId);
                                var drop       = document.getElementById(dropId);
                                if (!input || !typeSelect || !drop) return;
                                var timer    = null;
                                var activeIdx = -1;

                                function closeDropdown() {
                                    drop.style.display = 'none';
                                    drop.innerHTML = '';
                                    activeIdx = -1;
                                }

                                function renderItems(groups) {
                                    if (!groups.length) { closeDropdown(); return; }
                                    drop.innerHTML = groups.map(function (g) {
                                        var safe = g.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
                                        var val  = g.replace(/"/g, '&quot;');
                                        return '<div class="az-ac-item" data-val="' + val + '">' + safe + '</div>';
                                    }).join('');
                                    drop.style.display = 'block';
                                    drop.querySelectorAll('.az-ac-item').forEach(function (item) {
                                        item.addEventListener('mousedown', function (e) {
                                            e.preventDefault();
                                            input.value = this.dataset.val;
                                            closeDropdown();
                                        });
                                    });
                                    activeIdx = -1;
                                }

                                input.addEventListener('input', function () {
                                    if (typeSelect.value !== 'group') { closeDropdown(); return; }
                                    clearTimeout(timer);
                                    var q = this.value.trim();
                                    if (q.length < 2) { closeDropdown(); return; }
                                    timer = setTimeout(function () {
                                        fetch(azGroupsUrl + '?q=' + encodeURIComponent(q))
                                            .then(function (r) { return r.json(); })
                                            .then(renderItems)
                                            .catch(function () { closeDropdown(); });
                                    }, 350);
                                });

                                // Keyboard navigation
                                input.addEventListener('keydown', function (e) {
                                    var items = drop.querySelectorAll('.az-ac-item');
                                    if (!items.length) return;
                                    if (e.key === 'ArrowDown') {
                                        e.preventDefault();
                                        if (activeIdx >= 0) items[activeIdx].classList.remove('az-active');
                                        activeIdx = (activeIdx + 1) % items.length;
                                        items[activeIdx].classList.add('az-active');
                                        items[activeIdx].scrollIntoView({ block: 'nearest' });
                                    } else if (e.key === 'ArrowUp') {
                                        e.preventDefault();
                                        if (activeIdx >= 0) items[activeIdx].classList.remove('az-active');
                                        activeIdx = (activeIdx - 1 + items.length) % items.length;
                                        items[activeIdx].classList.add('az-active');
                                        items[activeIdx].scrollIntoView({ block: 'nearest' });
                                    } else if (e.key === 'Enter' && activeIdx >= 0) {
                                        e.preventDefault();
                                        input.value = items[activeIdx].dataset.val;
                                        closeDropdown();
                                    } else if (e.key === 'Escape') {
                                        closeDropdown();
                                    }
                                });

                                input.addEventListener('blur', function () {
                                    setTimeout(closeDropdown, 180);
                                });
                            }

                            // Close any open dropdown when clicking outside
                            document.addEventListener('click', function (e) {
                                if (!e.target.closest('.az-ac-dropdown') && !e.target.closest('input')) {
                                    document.querySelectorAll('.az-ac-dropdown').forEach(function (d) {
                                        d.style.display = 'none';
                                    });
                                }
                            });

                            // --- Edit modal population ---
                            document.addEventListener('DOMContentLoaded', function () {
                                // Wire up autocomplete for all 4 group inputs
                                initGroupAC('rule_value_input',  'rule_type_sel',  'az_drop_new_primary');
                                initGroupAC('extra_value_input', 'extra_type_sel', 'az_drop_new_extra');
                                initGroupAC('edit_rule_value',   'edit_rule_type', 'az_drop_edit_primary');
                                initGroupAC('edit_extra_value',  'edit_extra_type','az_drop_edit_extra');

                                var modal = document.getElementById('editRuleModal');
                                if (!modal) return;
                                modal.addEventListener('show.bs.modal', function (event) {
                                    var btn = event.relatedTarget;
                                    var d   = btn.dataset;

                                    modal.querySelector('#edit_rule_id').value        = d.id;
                                    modal.querySelector('#edit_rule_priority').value   = d.priority;
                                    modal.querySelector('#edit_rule_recursive').checked = d.recursive === '1';

                                    modal.querySelector('#edit_rule_type').value      = d.type;
                                    modal.querySelector('#edit_rule_value').value     = d.value;
                                    modal.querySelector('#edit_rule_profile').value   = d.profile;
                                    modal.querySelector('#edit_rule_entity').value    = d.entity;
                                    modal.querySelector('#edit_extra_type').value     = d.extratype  || '';
                                    modal.querySelector('#edit_extra_value').value    = d.extravalue || '';
                                });
                            });

                            function updateHint(type) {
                                var hint = document.getElementById('rule_value_hint');
                                var input = document.getElementById('rule_value_input');
                                if (type === 'domain') {
                                    hint.textContent = 'Dominio sin @ (ej: empresa.es). Todos los usuarios con ese dominio recibiran este perfil.';
                                    input.placeholder = 'empresa.es';
                                } else {
                                    hint.textContent = 'Nombre exacto del grupo en Azure AD (sensible a mayusculas).';
                                    input.placeholder = 'Nombre del grupo Azure AD';
                                }
                            }
                            function updateExtraHint(type) {
                                var hint = document.getElementById('extra_value_hint');
                                var input = document.getElementById('extra_value_input');
                                if (type === 'domain') {
                                    hint.textContent = 'Dominio sin @ (ej: empresa.es).';
                                    input.placeholder = 'empresa.es';
                                } else if (type === 'group') {
                                    hint.textContent = 'Nombre exacto del grupo en Azure AD.';
                                    input.placeholder = 'Nombre del grupo Azure AD';
                                } else {
                                    hint.textContent = 'Selecciona primero el tipo de segunda condicion.';
                                    input.placeholder = 'Solo si se elige tipo';
                                }
                            }
                        </script>

                        <!-- Edit rule modal -->
                        <div class="modal fade" id="editRuleModal" tabindex="-1" aria-labelledby="editRuleModalLabel" aria-hidden="true">
                            <div class="modal-dialog modal-lg">
                                <div class="modal-content">
                                    <div class="modal-header">
                                        <h5 class="modal-title" id="editRuleModalLabel"><i class="ti ti-pencil me-1"></i>Editar regla</h5>
                                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                                    </div>
                                    <form method="POST" action="<?= htmlspecialchars($selfUrl . '?tab=profiles', ENT_QUOTES) ?>" autocomplete="off">
                                        <?= Html::hidden('_glpi_csrf_token', ['value' => Session::getNewCSRFToken()]) ?>
                                        <input type="hidden" name="rule_id" id="edit_rule_id">
                                        <div class="modal-body">
                                            <div class="row g-3">
                                                <div class="col-md-3">
                                                    <label class="form-label fw-semibold">Tipo</label>
                                                    <select name="rule_type" id="edit_rule_type" class="form-select">
                                                        <option value="domain">Dominio de email</option>
                                                        <option value="group">Grupo de Azure AD</option>
                                                    </select>
                                                </div>
                                                <div class="col-md-5">
                                                    <label class="form-label fw-semibold">Valor <span class="text-danger">*</span></label>
                                                    <div class="position-relative">
                                                        <input type="text" name="rule_value" id="edit_rule_value" class="form-control" required autocomplete="off">
                                                        <div id="az_drop_edit_primary" class="az-ac-dropdown"></div>
                                                    </div>
                                                </div>
                                                <div class="col-md-2">
                                                    <label class="form-label fw-semibold">Prioridad</label>
                                                    <input type="number" name="rule_priority" id="edit_rule_priority" class="form-control" min="0" max="999">
                                                </div>
                                                <div class="col-md-2 d-flex align-items-end pb-1">
                                                    <div class="form-check form-switch">
                                                        <input type="checkbox" name="rule_recursive" id="edit_rule_recursive" class="form-check-input" role="switch">
                                                        <label class="form-check-label" for="edit_rule_recursive">Recursivo</label>
                                                    </div>
                                                </div>
                                                <div class="col-md-6">
                                                    <label class="form-label fw-semibold">Perfil GLPI <span class="text-danger">*</span></label>
                                                    <select name="rule_profile" id="edit_rule_profile" class="form-select" required>
                                                        <?php foreach ($profileList as $pid => $profile): ?>
                                                            <option value="<?= (int) $pid ?>"><?= htmlspecialchars($profile['name'], ENT_QUOTES) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>
                                                <div class="col-md-6">
                                                    <label class="form-label fw-semibold">Entidad</label>
                                                    <select name="rule_entity" id="edit_rule_entity" class="form-select">
                                                        <option value="0">Entidad raiz</option>
                                                        <?php foreach ($entityList as $eid => $entity): ?>
                                                            <option value="<?= (int) $eid ?>"><?= htmlspecialchars($entity['completename'], ENT_QUOTES) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>
                                                <div class="col-12">
                                                    <hr class="my-1">
                                                    <span class="badge bg-secondary">Y ademas (AND)</span>
                                                    <div class="row g-3 mt-1">
                                                        <div class="col-md-4">
                                                            <label class="form-label fw-semibold">Tipo segunda condicion</label>
                                                            <select name="extra_type" id="edit_extra_type" class="form-select">
                                                                <option value="">Sin segunda condicion</option>
                                                                <option value="domain">Dominio de email</option>
                                                                <option value="group">Grupo de Azure AD</option>
                                                            </select>
                                                        </div>
                                                        <div class="col-md-6">
                                                            <label class="form-label fw-semibold">Valor segunda condicion</label>
                                                            <div class="position-relative">
                                                                <input type="text" name="extra_value" id="edit_extra_value" class="form-control" placeholder="Opcional" autocomplete="off">
                                                                <div id="az_drop_edit_extra" class="az-ac-dropdown"></div>
                                                            </div>
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                        <div class="modal-footer">
                                            <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancelar</button>
                                            <button type="submit" name="update_rule" class="btn btn-primary">
                                                <i class="ti ti-device-floppy me-1"></i>Guardar cambios
                                            </button>
                                        </div>
                                    </form>
                                </div>
                            </div>
                        </div>

                    <?php endif; ?>

                </div><!-- /.card-body -->
            </div><!-- /.card -->

        </div>
    </div>
</div>

<?php Html::footer(); ?>