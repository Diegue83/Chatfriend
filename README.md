# Mensajería en Rust — prototipo

App sencilla para mensajear con amigos: salas de chat con código de
invitación, envío y guardado de fotos y videos, llamadas de audio
(pensadas para seguir hablando mientras juegas) y agenda de eventos
con recordatorio.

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
  sin servicios externos. Guarda cuentas, salas, historial de
  mensajes, eventos y los archivos subidos en disco. También hace la
  **señalización WebRTC** (intercambia offer/answer/ICE entre los
  teléfonos); el audio viaja directo entre teléfonos (P2P), no pasa
  por el servidor.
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
│   ├── src/             # frontend vanilla (index.html, styles.css, main.js)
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
opcionales: `PORT`, `DATABASE_PATH` (default `mensajeria.db`),
`UPLOADS_DIR` (default `uploads/`).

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

### Caveats del plan gratuito

- **Se duerme**: tras unos 15 minutos sin tráfico, el servicio se
  apaga (spin-down) y la primera petición lo despierta, tardando
  decenas de segundos. Para chat entre amigos es tolerable; las
  llamadas y mensajes en vivo se cortan mientras duerme.
- **Filesystem efímero**: el disco del contenedor se borra en cada
  reinicio y cada redeploy. Como el prototipo guarda todo en SQLite
  (`mensajeria.db`) y las fotos/videos en `uploads/`, **las cuentas,
  el historial y los medios se pierden** al reiniciar. En el plan
  gratuito sirve para probar, no para guardar la conversación.
- **Opciones para que los datos duren**:
  - **Postgres de Render** para cuentas/salas/mensajes/eventos. La
    capa de datos del servidor está encapsulada en su propio módulo
    con SQL portable, pensado para cambiar SQLite por Postgres
    (con `sqlx` o `tokio-postgres`) sin reescribir los handlers.
    Ojo: el Postgres gratuito de Render también tiene límites y
    caducidad; revisa las condiciones vigentes.
  - **Disco persistente de Render** (planes de pago): monta un disco
    y apunta `DATABASE_PATH` y `UPLOADS_DIR` dentro de él; el
    `render.yaml` trae el bloque comentado listo para descomentar.
  - **Medios en almacenamiento externo**: guardar fotos/videos en
    Cloudflare R2 o Supabase Storage (ambos con capa gratuita) y
    dejar en la base solo la URL. Es lo más robusto si el chat crece,
    porque los videos llenan cualquier disco chico.
- El plan gratuito también limita horas de cómputo al mes y ancho de
  banda; revisa los límites vigentes en Render antes de depender de él.

## Compilar la app

### Con GitHub Actions (sin instalar nada)

1. Sube esta carpeta a un repo de GitHub.
2. En la pestaña **Actions**, corre el workflow
   *Compilar app Android y servidor* (también corre solo al hacer
   push a `main` tocando `app/` o `servidor/`).
3. Descarga los artefactos: `mensajeria-apk-debug` (APK instalable
   directo en el teléfono) y `servidor-mensajeria-linux`.

El APK es de depuración: sirve para probar entre amigos, no para
Play Store (eso requiere firma con tu keystore, ver abajo).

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

1. Arranca el servidor y comparte su URL con tus amigos.
2. Cada quien se registra en la app con nombre y clave.
3. Crea una sala y comparte el **código de invitación**; tus amigos
   se unen con ese código.
4. En la sala: chat de texto, adjuntar fotos/videos (quedan guardados
   en el servidor y se ven en el historial), llamar por audio a quien
   esté conectado, y crear eventos; el servidor avisa por la app
   unos 15 minutos antes de que empiece cada evento.

## Qué falta para producción

- **HTTPS/WSS**: hoy el prototipo habla HTTP/WS plano. En producción
  pon el servidor detrás de un proxy con TLS (Caddy o nginx con
  Let's Encrypt) y usa `https://` / `wss://`. Sin esto, claves y
  mensajes viajan legibles por la red.
- **Servidor TURN**: las llamadas usan STUN público de Google, que
  basta en muchas redes, pero entre redes con NAT estricto (datos
  móviles, algunos routers) el audio P2P no conecta. Para llamadas
  confiables monta un TURN (por ejemplo coturn) y agrégalo a la
  configuración ICE en `app/src/main.js`.
- **Notificaciones push**: sin FCM, los mensajes y recordatorios solo
  llegan con la app abierta/conectada. Producción necesita Firebase
  Cloud Messaging y registrar el token del dispositivo en el servidor.
- **Firma del APK**: genera tu keystore, configura la firma en el
  proyecto Android y compila en release para distribuir o subir a
  Play Store. Guarda el keystore respaldado: si lo pierdes, no
  puedes actualizar la app publicada.
- **Endurecimiento**: límite de intentos de login, expiración de
  sesiones, cuotas de subida por usuario, respaldos de la base de
  datos y de `uploads/`, y logs.

## Limitaciones honestas del prototipo

- **Seguridad básica**: contraseñas con hash (argon2) y tokens de
  sesión, pero sin TLS por defecto, sin límite de intentos y sin
  verificación de identidad más allá del código de invitación.
  Quien tenga el código entra a la sala.
- **Sin cifrado extremo a extremo**: el servidor ve los mensajes y
  archivos (necesario para el historial y los recordatorios). No lo
  uses para conversaciones sensibles.
- **Llamadas 1 a 1** dentro de la sala; no hay llamada grupal.
- El **foreground service** de audio en segundo plano está preparado
  (permisos + servicio Kotlin + comandos Rust), pero el último paso
  de conexión se hace sobre el proyecto Android generado; hasta
  entonces, minimizar la app durante una llamada puede cortar el
  audio según el teléfono.
- Sin push, sin indicador de "escribiendo", sin reacciones ni hilos:
  es deliberadamente sencillo.
