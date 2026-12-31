# Chatfriends — mensajería en Rust (prototipo)

App sencilla y **privada** para mensajear con amigos: cada persona
tiene sus propios chats — conversaciones privadas 1 a 1 con amigos
aceptados y chats grupales — con **cifrado de extremo a extremo**,
fotos, videos y notas de voz cifrados que solo se ven/escuchan dentro de la app, mensajes efímeros opcionales, llamadas
de audio (pensadas para seguir hablando mientras juegas) y agenda
de eventos con recordatorio por conversación.

El acceso es **limitado**: solo entra quien el administrador invite
con un código de un solo uso o apruebe manualmente. Cada usuario
tiene un **ID único compartible** (tipo `CF-7K2QX9`) con el que se
agrega a otros como amigos; sin amistad aceptada no hay mensajes
privados, llamadas ni presencia en línea.

Es un **prototipo funcional**, no un producto terminado. Lee la
sección [Limitaciones](#limitaciones-honestas-del-prototipo) antes
de usarlo con datos que te importen.

## Arquitectura y por qué este stack

```
┌─────────────────────────┐        HTTPS/WSS (en producción)
│  App Android (Tauri 2)  │  ───────────────────────────────┐
│  Rust + frontend web    │                                  ▼
│  ligero (vanilla JS)    │                    ┌──────────────────────────┐
└─────────────────────────┘                    │  Servidor Rust (axum)    │
        ▲                                      │  · cuentas y sesiones    │
        │  audio WebRTC (P2P)                  │  · salas y chat (WS)     │
        └─────────────────────────────────────▶│  · señalización WebRTC   │
              entre teléfonos                  │  · fotos/videos (disco)  │
                                               │  · eventos + recordatorios│
                                               │  · SQLite                │
                                               └──────────────────────────┘
```

- **App: Tauri 2** (backend Rust + frontend web en vanilla JS, sin
  frameworks). Se eligió porque el WebView de Android ya trae
  **WebRTC y `getUserMedia`**: las llamadas de audio, el micrófono y
  el acceso a cámara/galería funcionan sin escribir puentes JNI
  frágiles, que es lo que costaría una UI Rust pura (Slint/egui) para
  esta app en concreto. Rust sigue siendo el núcleo nativo y el
  frontend es ligero.
- **Servidor: Rust con axum + WebSocket + SQLite.** Un solo binario,
  sin servicios externos. Guarda cuentas, amistades, grupos,
  historial **cifrado**, eventos cifrados y los blobs de archivos
  cifrados en disco. También hace la **señalización WebRTC**
  (intercambia offer/answer/ICE entre los teléfonos); el audio viaja
  directo entre teléfonos (P2P), no pasa por el servidor.
- **Cifrado de extremo a extremo (E2EE).** Cada dispositivo genera
  su par de claves ECDH P-256 (WebCrypto); la privada nunca sale del
  teléfono y la pública se registra en el servidor. Cada mensaje,
  evento y clave de archivo se cifra **por destinatario** (ECDH +
  HKDF → AES-GCM, IV único por copia): en un grupo se cifra una
  copia para cada miembro. El servidor solo almacena y reenvía
  ciphertext; **no puede leer** mensajes, títulos de eventos ni
  fotos/videos. Sí ve metadatos: quién habla con quién, cuándo,
  tamaños, nombres de usuario y de grupo, y las claves públicas.
  Cada amigo muestra su **huella de seguridad** para verificarla en
  persona, y la app avisa si la clave de un contacto cambia.
- **Multimedia solo en la app.** Fotos y videos se cifran en el
  teléfono antes de subir (clave aleatoria por archivo, envuelta
  para cada destinatario); el servidor guarda el blob cifrado y
  solo lo entrega con sesión válida a quien tenga copia autorizada.
  En la app se descifra en memoria y se ve en un visor interno:
  no hay botón de descargar, guardar en galería ni abrir en otra
  app. Límite honesto: no se pueden impedir capturas de pantalla
  ni fotos de la pantalla con otro dispositivo.
- **Llamadas en segundo plano:** en Android, para que el audio siga
  con la app minimizada mientras juegas, hace falta un *foreground
  service* de tipo micrófono con su notificación. El proyecto deja
  los permisos declarados y el servicio Kotlin preparado; ver
  `app/android-fuente/` y los comentarios en el código para el paso
  de conexión final tras generar el proyecto Android.

## Estructura

```
mensajeria-rust/
├── servidor/            # crate Rust: API REST + WebSocket + SQLite
│   ├── Cargo.toml
│   ├── Dockerfile       # imagen para Render / Docker
│   └── src/
├── render.yaml          # Blueprint de Render (Web Service Docker)
├── app/                 # app Tauri 2
│   ├── src/             # frontend vanilla (index.html, styles.css, main.js, crypto.js)
│   ├── src-tauri/       # backend Rust, tauri.conf.json, capabilities
│   └── android-fuente/  # foreground service Kotlin para llamadas
└── .github/workflows/
    └── build-android.yml  # compila APK + binario del servidor
```

## Correr el servidor

Requisitos: Rust estable ([rustup.rs](https://rustup.rs)).

```bash
cd servidor
cargo run --release
```

Queda escuchando en `http://0.0.0.0:8080`. Variables de entorno
opcionales: `PORT`, `DATABASE_URL` (Postgres de Neon; si está, todo
persiste ahí, blobs incluidos), `DATABASE_PATH` (SQLite si no hay
`DATABASE_URL`, default `mensajeria.db`), `UPLOADS_DIR` (blobs en
disco en modo SQLite, default `uploads/`), `ADMIN_USUARIO` + `ADMIN_CLAVE`
(el admin se siembra desde el entorno; nadie se registra como admin
desde la app. Solo sin variables y con la BD vacía el primer
registro queda admin, como bootstrap).

Para probarlo con amigos fuera de tu red necesitas que el servidor
sea alcanzable: un VPS, o tu máquina con el puerto abierto /
un túnel. En la app, en la pantalla de acceso, escribes la URL del
servidor (por ejemplo `http://192.168.1.50:8080` en tu red local).

## Desplegar en Render

El proyecto trae `servidor/Dockerfile` y un `render.yaml` (Blueprint)
listos. Pasos:

1. Sube esta carpeta a un repo de GitHub.
2. En [Render](https://render.com): **New → Blueprint**, conecta el
   repo y Render crea el Web Service `mensajeria-servidor` desde el
   `render.yaml`. (O créalo a mano: **New → Web Service**, runtime
   Docker, Dockerfile en `servidor/Dockerfile`.)
3. Render compila la imagen, inyecta la variable `PORT` (el servidor
   la lee y escucha en `0.0.0.0`) y te da una URL
   `https://mensajeria-servidor.onrender.com`. Esa URL, con HTTPS
   incluido, es la que escribes en la app como servidor. Los
   WebSocket funcionan sobre esa misma URL (`wss://`).

### Persistencia con Neon (recomendado, v0.6.0)

Para que cuentas, historial y archivos sobrevivan a reinicios:

1. Crea un proyecto gratuito en [neon.tech](https://neon.tech) y
   copia su connection string
   (`postgres://...?sslmode=require`).
2. En Render → tu servicio → **Environment**, añade `DATABASE_URL`
   con esa connection string y redespliega. En el log debe salir
   `base de datos: Postgres (DATABASE_URL); blobs en archivos.datos`.
3. Para las migraciones con Flyway, crea en GitHub (Settings →
   Secrets and variables → Actions) el secreto `NEON_DATABASE_URL`
   con la misma connection string y lanza a mano el workflow
   *Migraciones de base de datos (Flyway + Neon)*. Es un secreto
   distinto del de Render: uno es de runtime y otro de migraciones.
4. Ojo al límite del plan gratuito de Neon: **~0.5 GB** de
   almacenamiento y los blobs cuentan (cada archivo puede pesar
   hasta 50 MB). Detalle completo, diagrama de tablas, restauración
   y cómo añadir migraciones: `servidor/migraciones/README.md`.

Sin `DATABASE_URL`, el servidor sigue con SQLite en el disco
efímero de Render, como hasta v0.5.0.

### Caveats del plan gratuito

- **Se duerme**: tras unos 15 minutos sin tráfico, el servicio se
  apaga (spin-down) y la primera petición lo despierta, tardando
  decenas de segundos. Para chat entre amigos es tolerable; las
  llamadas y mensajes en vivo se cortan mientras duerme.
- **Filesystem efímero**: el disco del contenedor se borra en cada
  reinicio y cada redeploy. Con `DATABASE_URL` (Neon) ya no importa:
  cuentas, historial, eventos y blobs viven en Postgres. Sin ella,
  SQLite (`mensajeria.db`) + `uploads/` **se pierden** al reiniciar.
- **Opciones para que los datos duren**:
  - **Neon (v0.6.0, recomendado)**: ver la sección anterior. La capa
    de datos (`servidor/src/db.rs`) habla un solo SQL con dos
    motores (Postgres/SQLite) sin tocar los handlers, y el esquema
    se versiona con Flyway en `servidor/migraciones/`.
  - **Disco persistente de Render** (planes de pago): monta un disco
    y apunta `DATABASE_PATH` y `UPLOADS_DIR` dentro de él; el
    `render.yaml` trae el bloque comentado listo para descomentar.
  - **Medios en almacenamiento externo**: si los blobs llenan la
    cuota de Neon, guardar fotos/videos en Cloudflare R2 o Supabase
    Storage y dejar en la base solo la referencia.
- El plan gratuito también limita horas de cómputo al mes y ancho de
  banda; revisa los límites vigentes en Render antes de depender de él.

## Compilar la app

### Con GitHub Actions (sin instalar nada)

1. Sube esta carpeta a un repo de GitHub.
2. En la pestaña **Actions**, corre el workflow
   *Compilar app Android y servidor* (también corre solo al hacer
   push a `main` tocando `app/` o `servidor/`).
3. Descarga los artefactos: `chatfriend-apk-release` (APK release
   optimizado y firmado, instalable directo en el teléfono y ligero
   para compartir por WhatsApp) y `servidor-mensajeria-linux`.

La firma del APK release se hace en el propio GitHub: si no hay
secrets de firma configurados, el workflow genera una llave
(keystore) desechable en el runner en cada corrida.

> **Advertencia:** con la llave desechable, **cada corrida firma con
> una llave distinta**. Android no permite instalar la versión nueva
> encima de la anterior: hay que **desinstalar la app antes** de
> instalar la nueva, y al desinstalar se borran los datos locales,
> incluida la llave privada E2EE del dispositivo (se pierde el
> historial cifrado en ese teléfono y tu huella cambia para tus
> amigos). Para poder actualizar sin desinstalar, fija una llave
> persistente con secrets:

### Fijar la llave de firma (una sola vez)

1. Genera tu keystore en tu computadora (requiere Java/keytool) y
   guárdalo respaldado; si lo pierdes, no podrás actualizar la app:

   ```bash
   keytool -genkeypair -v -keystore chatfriend-release.jks \
     -alias chatfriend -keyalg RSA -keysize 2048 -validity 10000
   ```

2. Conviértelo a base64 en una sola línea:

   ```bash
   base64 -w0 chatfriend-release.jks   # en macOS: base64 -i chatfriend-release.jks
   ```

3. En GitHub: repo → **Settings → Secrets and variables → Actions →
   New repository secret**, crea estos 4 secrets:
   - `KEYSTORE_BASE64`: la salida del paso 2.
   - `KEYSTORE_PASSWORD`: contraseña del keystore.
   - `KEY_ALIAS`: el alias (p. ej. `chatfriend`).
   - `KEY_PASSWORD`: contraseña de la llave.

Con esos secrets el workflow usa siempre la misma llave y las
versiones nuevas se instalan encima sin perder datos. Sin ellos,
sigue funcionando con la llave desechable y la advertencia de arriba.
Para Play Store además haría falta subir un AAB firmado con esa
misma llave persistente.

### Localmente

Requisitos: Rust, Node (solo para el CLI), Java 17, Android Studio
con SDK y NDK, y las variables `ANDROID_HOME` / `NDK_HOME`.

```bash
cargo install tauri-cli --version "^2" --locked
rustup target add aarch64-linux-android armv7-linux-androideabi \
                  i686-linux-android x86_64-linux-android

cd app
cargo tauri android init      # genera src-tauri/gen/android (una vez)
cargo tauri android dev       # probar en teléfono/emulador conectado
cargo tauri android build --debug --apk   # APK de depuración
```

Antes del primer build, genera los iconos:
`cargo tauri icon ruta/a/tu-icono.png` (ver `app/src-tauri/icons/`).

Tras `android init`, conecta el foreground service de llamadas:
copia `app/android-fuente/CallForegroundService.kt` al proyecto
generado y declara el servicio y permisos en el
`AndroidManifest.xml`, como indican los comentarios del archivo.

## Cómo se usa

1. Arranca el servidor y comparte su URL solo con quien tú quieras.
2. **El admin viene del entorno** (`ADMIN_USUARIO` + `ADMIN_CLAVE`
   en Render): entra con esa cuenta. Desde la pestaña Admin
   generas códigos de invitación de un solo uso para tus amigos, o
   apruebas a quien se registre sin código (queda «pendiente» hasta
   que lo apruebes). También puedes desactivar a alguien.
3. Cada quien comparte su **ID único** (`CF-XXXXXX`, en su Perfil) y
   se agregan buscándose por ese ID exacto y aceptando la solicitud
   de amistad. No hay directorio público.
4. La app ya viene apuntando al servidor
   `https://chatfriend-vkob.onrender.com`, fijo en el código: no hay
   campo de URL en la interfaz. En **Chats** ves solo tus
   conversaciones privadas 1 a 1; los grupos viven en su propia
   pestaña **Grupos**, donde los creas, te unes con código y ves tu
   lista de grupos (solo usuarios aprobados pueden unirse). Al
   generar un código de invitación, el botón **Compartir invitación**
   comparte solo el código (el APK se comparte por WhatsApp u otro
   medio; el servidor ya viene en la app).
5. En cada conversación: chat cifrado, fotos/videos cifrados que
   solo se ven en la app, llamada de audio con amigos en línea, y
   agenda de eventos cifrados con recordatorio ~15 minutos antes.
   Quien entra tarde a un grupo no puede leer los mensajes ni
   eventos anteriores a su ingreso.

## Qué falta para producción

- **HTTPS/WSS**: el contenido ya va cifrado extremo a extremo, pero
  las contraseñas de login, los tokens de sesión y los metadatos
  necesitan TLS. En Render ya viene HTTPS incluido; en un VPS pon
  Caddy o nginx con Let's Encrypt y usa `https://` / `wss://`.
- **Servidor TURN**: la app pide `GET /api/ice` antes de llamar
  (defecto: STUN de Google + TURN público de OpenRelay para atravesar
  NAT estricto en pruebas). Para llamadas confiables monta coturn
  propio y ponlo en `ICE_SERVERS_JSON` en Render.
- **Notificaciones push**: sin FCM, los avisos llegan con la app viva
  (plugin de notificaciones de Tauri); con la app cerrada no llega
  nada. La solución real sin FCM es el servicio persistente de la
  versión Kotlin.
- **Firma del APK**: el workflow ya compila release firmado con una
  llave generada en GitHub (desechable por corrida si no fijas
  secrets; ver «Fijar la llave de firma» arriba). Para distribuir en
  serio o subir a Play Store, fija tu keystore persistente con los
  secrets y guárdalo respaldado: si lo pierdes, no puedes actualizar
  la app publicada.
- **Endurecimiento**: límite de intentos de login, expiración de
  sesiones, cuotas de subida por usuario, respaldos de la base de
  datos y de `uploads/`, y logs.

## Limitaciones honestas del prototipo

- **E2EE sin Double Ratchet**: el cifrado es ECDH estático por
  pareja de dispositivos, sin *forward secrecy* completo tipo
  Signal. Si alguien roba tu clave privada del dispositivo, puede
  descifrar tu historial guardado en el servidor. La mejora futura
  es Double Ratchet con claves efímeras; no está implementada a
  medias a propósito.
- **Perder el dispositivo = perder el historial**: la clave privada
  vive solo en el teléfono (IndexedDB). Sin respaldo ni
  multi-dispositivo: en un teléfono nuevo generas clave nueva, tus
  amigos ven el aviso de cambio de clave, y los mensajes anteriores
  no se pueden descifrar ahí.
- **Metadatos visibles para el servidor**: cuentas, amistades,
  grupos, fechas, tamaños y claves públicas. El contenido no.
- **Foto de perfil sin E2EE**: puedes ponerte foto (se reduce a
  máx. 512px en el teléfono), pero a diferencia de los mensajes
  **no va cifrada de extremo a extremo**: el servidor la almacena y
  solo la sirve a ti y a tus amigos aceptados. Sin foto se muestra
  un avatar con tu inicial.
- **Nadie ve a otros usuarios sin su código**: no hay directorio ni
  búsqueda por nombre; las vistas de otros usuarios (miembros de
  grupo, amigos, solicitudes, conversaciones) no incluyen su ID
  `CF-XXXXXX`, así que compartir grupo con alguien no revela su ID
  para agregarlo sin que lo comparta. Solo el admin ve la lista de
  usuarios en su panel.
- **Sin límite de intentos de login** ni expiración de sesiones
  todavía; el registro cerrado y la aprobación del admin reducen
  la superficie, pero no sustituyen eso.
- **Llamadas 1 a 1** entre amigos; no hay llamada grupal.
- El **foreground service** de audio en segundo plano está preparado
  (permisos + servicio Kotlin + comandos Rust), pero el último paso
  de conexión se hace sobre el proyecto Android generado; hasta
  entonces, minimizar la app durante una llamada puede cortar el
  audio según el teléfono.
- Sin push, sin indicador de "escribiendo", sin reacciones ni hilos:
  es deliberadamente sencillo.

## Publicar una actualización

La app se actualiza sola en el sentido de avisar: al entrar (y con el
botón "Buscar actualización" en Perfil) consulta `GET /api/version` en
el servidor; si anuncia una versión mayor, ofrece descargar el APK en
el navegador y Android lo instala encima, porque va firmado con la
misma llave fija. Para publicar una versión nueva:

1. Sube la versión en `app/src-tauri/tauri.conf.json` **y** en la
   constante `VERSION_APP` de `app/src/main.js` (deben coincidir).
2. Compila el APK release en GitHub Actions y descárgalo.
3. Sube el APK a un lugar descargable con enlace directo: un GitHub
   Release público, o cualquier hosting de archivos. El repo es
   privado, así que el enlace debe ser accesible sin iniciar sesión.
4. En Render, actualiza las variables `VERSION_APP` (ej. `0.6.0`),
   `URL_APK` (enlace directo al APK) y `NOTAS_VERSION` (qué cambió,
   en una línea). Al guardar, Render redespliega el servidor.
5. Tus amigos verán el aviso al abrir la app. Sin `URL_APK` o con la
   misma versión, la app no ofrece nada.


## Novedades v0.5.0

Admin solo desde entorno, diagnóstico de llamada con ICE restart,
huella discreta (solo avisa si la clave de un contacto cambia),
efímeros también en multimedia desde la previsualización, botón
atrás del SO por capas, perfil tocando la cabecera del chat,
compositor redistribuido (enviar al escribir, micrófono en vacío),
envío de archivo con previsualización/ajuste/texto/efímero, sección
Info con multimedia compartida, descarga solo con permiso de todos,
fondos de chat y colores/transparencia/difuminado de burbujas, y
panel de stickers cerrable sin seleccionar.

## Novedades v0.6.0

Persistencia real: con `DATABASE_URL` el servidor guarda todo en
Postgres de Neon (cuentas, historial cifrado, eventos, foto de
perfil y blobs multimedia en BYTEA), así los datos sobreviven al
disco efímero de Render; sin la variable, SQLite como siempre. El
esquema se gestiona con migraciones Flyway versionadas
(`servidor/migraciones/`) aplicadas por GitHub Actions con el
secreto `NEON_DATABASE_URL`, separado del `DATABASE_URL` de runtime.
Ojo al límite de almacenamiento gratuito de Neon (~0.5 GB, blobs
incluidos). La política de borrar mensajes tras entrega queda
preparada pero desactivada (`BORRAR_TRAS_ENTREGA=false`) hasta
aprobar su impacto en el historial. Sin cambios de API ni de
cliente. Guía completa: `servidor/migraciones/README.md`.
