# Mensajería — app Tauri 2

Frontend vanilla (`src/`: HTML/CSS/JS sin build step) + backend Rust mínimo
(`src-tauri/`). Toda la lógica habla directo con el servidor (REST + WebSocket
+ WebRTC); la URL del servidor se configura en la pantalla de login.

## Correr

Requiere Rust + prerrequisitos de Tauri 2 para tu plataforma, y Node para la CLI.

```bash
npm install
npm run tauri icon ruta/a/icono-1024.png   # genera src-tauri/icons/ (ver icons/README.md)
npm run dev                                 # escritorio (ventana 420×800, tipo móvil)
```

Android (requiere Android SDK/NDK y JDK 17):

```bash
npm run android:init   # genera src-tauri/gen/android/
# luego: copiar android-fuente/CallForegroundService.kt y fusionar
# android-fuente/AndroidManifest-permisos.xml (instrucciones en ambos archivos)
npm run android:dev
```

## Qué está funcional

- Login/registro con servidor configurable (persistido en localStorage).
- Salas: crear (muestra/copia código), unirse con código, listar.
- Chat: historial, mensajes en vivo por WS con reconexión automática
  (backoff 1s→30s), adjuntar foto/video con vista previa y descarga.
- Llamada de audio WebRTC 1 a 1: presencia, invitación entrante
  aceptar/rechazar, mute, colgar, duración, STUN público de Google.
- Agenda por sala: crear/listar/borrar eventos, aviso visual + vibración +
  Notification al llegar `{tipo:"recordatorio"}`.

## Qué es esqueleto / falta

- **Audio en segundo plano Android**: el foreground service Kotlin está
  escrito (`android-fuente/CallForegroundService.kt`) y el JS ya invoca los
  comandos Tauri `start_call_service`/`stop_call_service`, pero esos comandos
  Rust solo loguean: falta el puente Rust→Kotlin (plugin Tauri propio o JNI).
  Detalle en los comentarios de `src-tauri/src/lib.rs` y del propio `.kt`.
- **TURN**: solo hay STUN; entre redes con NAT simétrico/CGNAT la llamada
  puede no conectar. Producción necesita coturn (comentado en `src/main.js`).
- **CSP desactivada** (`"csp": null` en `tauri.conf.json`): necesario porque
  el servidor es configurable en tiempo de ejecución (http/ws arbitrarios y
  media servida por él). Si el servidor queda fijo, conviene una CSP estricta.
- **HTTP en claro en Android**: con servidor `http://` hay que añadir
  `android:usesCleartextTraffic="true"` (nota en el snippet del manifest);
  `getUserMedia` además exige contexto seguro (https o localhost) en web.
- Iconos sin generar (ver `src-tauri/icons/README.md`).
