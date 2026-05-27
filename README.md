# Azure SSO — Plugin para GLPI 11.x

Añade un botón **"Iniciar sesión con Microsoft"** en la pantalla de login de GLPI e implementa el flujo **OAuth 2.0 / OpenID Connect** contra tu tenant de **Microsoft Azure AD (Entra ID)**.

---

## Estructura del plugin

```
plugins/azuresso/
├── setup.php               ← Declaración del plugin y registro de hooks
├── hook.php                ← Inyección del botón en el login
├── src/
│   ├── SsoConfig.php       ← Lectura/escritura de configuración en glpi_configs
│   └── OAuthClient.php     ← Cliente OAuth2 (sin dependencias externas, usa cURL)
└── front/
    ├── config.form.php     ← Página de configuración para administradores
    ├── redirect.php        ← Inicia el flujo SSO (genera state + redirige a Azure AD)
    └── callback.php        ← Recibe el código, intercambia token, crea sesión GLPI
```

---

## Requisitos

| Requisito | Versión mínima |
|-----------|---------------|
| GLPI      | 11.0.x        |
| PHP       | 8.1           |
| Extensión | `curl`        |

---

## Instalación

1. Copia la carpeta `azuresso/` en el directorio `plugins/` de tu instalación GLPI:
   ```
   /var/www/html/glpi/plugins/azuresso/
   ```
2. Entra en GLPI como administrador → **Configuración → Plugins**.
3. Localiza **Azure SSO** y haz clic en **Instalar** y luego en **Activar**.
4. Haz clic en **Configuración** para acceder a la página de ajustes.

---

## Registro de la aplicación en Azure AD (Entra ID)

### 1. Crear el registro de aplicación

1. Accede a [portal.azure.com](https://portal.azure.com) con una cuenta de administrador.
2. Ve a **Azure Active Directory → Registros de aplicaciones → Nueva aplicación**.
3. Rellena los campos:
   - **Nombre**: `GLPI SSO` (o el nombre que prefieras)
   - **Tipos de cuenta compatibles**: *Cuentas de este directorio organizativo únicamente*
4. En **URI de redirección**, selecciona **Web** e introduce la URL de callback:
   ```
   https://TU-GLPI.ejemplo.com/plugins/azuresso/front/callback.php
   ```
5. Haz clic en **Registrar**.

### 2. Anotar los identificadores

En la página de información general de la aplicación recién creada copia:

| Campo | Dónde se encuentra |
|-------|--------------------|
| **Tenant ID** | *ID de directorio (tenant)* |
| **Client ID** | *ID de aplicación (cliente)* |

### 3. Crear un secreto de cliente

1. Ve a **Certificados y secretos → Secretos de cliente → Nuevo secreto de cliente**.
2. Introduce una descripción y elige la caducidad.
3. **Copia el valor** inmediatamente (no volverá a ser visible).

### 4. Permisos de API

El plugin sólo necesita los permisos delegados por defecto que incluye la solicitud `openid profile email User.Read`. Normalmente no requieren consentimiento adicional del administrador, pero si tu tenant es restrictivo:

1. Ve a **Permisos de API → Agregar un permiso → Microsoft Graph → Permisos delegados**.
2. Añade: `openid`, `profile`, `email`, `User.Read`.
3. Haz clic en **Conceder consentimiento de administrador** si se solicita.

---

## Configuración del plugin en GLPI

Rellena los campos de **Configuración → Plugins → Azure SSO → Configuración**:

| Campo | Valor |
|-------|-------|
| **Tenant ID** | ID del directorio copiado del paso 2 |
| **Client ID** | ID de aplicación copiado del paso 2 |
| **Client Secret** | Valor del secreto creado en el paso 3 |
| **Redirect URI** | `https://TU-GLPI.ejemplo.com/plugins/azuresso/front/callback.php` (idéntico al registrado en Azure) |
| **Texto del botón** | Personalizable (por defecto: *Iniciar sesión con Microsoft*) |
| **Crear usuario automáticamente** | Activa si quieres que los usuarios de Azure AD se creen en GLPI la primera vez que accedan |
| **Perfil por defecto** | Perfil GLPI que se asignará a los nuevos usuarios creados automáticamente |

---

## Cómo funciona el flujo

```
Usuario           GLPI (plugin)             Azure AD            Microsoft Graph
  │                    │                        │                       │
  │─ clic botón SSO ──►│                        │                       │
  │                    │── redirect (state) ───►│                       │
  │◄───────────────────│   Azure AD login        │                       │
  │─── credenciales ───────────────────────────►│                       │
  │                    │◄── code + state ────────│                       │
  │                    │── POST /token ─────────►│                       │
  │                    │◄── access_token ─────────│                       │
  │                    │─────────────── GET /me ──────────────────────►│
  │                    │◄────────────── user info ─────────────────────│
  │                    │  (busca/crea usuario GLPI)                     │
  │◄── sesión GLPI ────│                        │                       │
```

---

## Seguridad

- El parámetro `state` se genera con `random_bytes(16)` y se compara con `hash_equals()` para prevenir ataques CSRF en el flujo OAuth2.
- El `client_secret` se almacena en la tabla `glpi_configs` de la base de datos (mismo nivel de acceso que otras credenciales de GLPI).
- Las redirecciones post-login sólo aceptan rutas relativas para evitar *open redirects*.
- La verificación SSL (`CURLOPT_SSL_VERIFYPEER`) está activada en todas las peticiones HTTP.

---

## Solución de problemas

| Síntoma | Causa probable |
|---------|---------------|
| El botón no aparece | El plugin no está activo o los 4 campos obligatorios están vacíos |
| `AADSTS50011`: redirect_uri no coincide | El Redirect URI del plugin no es idéntico al registrado en Azure AD |
| `AADSTS700016`: app no encontrada | Client ID o Tenant ID incorrectos |
| "Usuario no existe en GLPI" | Activa *Crear usuario automáticamente* o crea el usuario con el mismo UPN de Azure AD |
| Error cURL | El servidor no tiene salida HTTPS a `login.microsoftonline.com` o `graph.microsoft.com` |

---

## Desinstalación

Configuración → Plugins → Azure SSO → **Desactivar** → **Desinstalar**.

Todos los valores almacenados en `glpi_configs` con contexto `plugin:azuresso` se eliminan automáticamente.
