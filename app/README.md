# Chatfriends — app Tauri 2

Frontend vanilla (`src/`: HTML/CSS/JS sin build step) + backend Rust mínimo
(`src-tauri/`). Toda la lógica habla directo con el servidor (REST + WebSocket
+ WebRTC). La app apunta fijo a
`https://chatfriend-vkob.onrender.com` (constante `SERVIDOR` en
`src/main.js`): no hay campo de URL en la interfaz.

Chat privado con **acceso limitado** y **cifrado de extremo a extremo (E2EE)**:
cada persona tiene sus propios chats — conversaciones privadas 1 a 1 entre
amigos aceptados y grupos con varios miembros — y el servidor nunca ve texto
plano ni archivos en claro.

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

## APK para compartir (release firmado en GitHub)

El workflow de GitHub Actions compila el APK en **release** (optimizado,
ligero para compartir por WhatsApp; el debug pesaba 115 MB) y lo firma
en el propio runner: si existen los secrets `KEYSTORE_BASE64`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS` y `KEY_PASSWORD` usa esa llave
persistente; si no, genera una llave desechable en cada corrida.

> **Advertencia:** con la llave desechable cada corrida firma distinto
> y Android obliga a **desinstalar la app antes** de instalar la
> versión nueva, borrando los datos locales y la llave privada E2EE
> del dispositivo (se pierde el historial en ese teléfono). Fija la
> llave persistente con los 4 secrets para actualizar sin desinstalar;
> los pasos están en el README raíz, sección «Fijar la llave de firma».

El artefacto se llama `chatfriend-apk-release`.

> WebCrypto (`crypto.subtle`) exige **contexto seguro**: https, localhost o el
> origen propio de Tauri. Con un servidor `http://` en la red local, el
> cifrado (y el micrófono) no estarán disponibles en navegador.

## Qué está funcional

- **Acceso limitado**: registro con código de invitación opcional; sin código
  la cuenta queda `pendiente` (vista de espera con «Comprobar estado») hasta
  que el admin la aprueba. Rechazados/desactivados no entran (403).
- **Chats** (pestaña principal): solo conversaciones privadas 1 a 1 con
  amigos, ordenadas por actividad (`GET /api/conversaciones`). Un mensaje
  en vivo de otra conversación reordena la lista y muestra un toast
  discreto sin contenido.
- **Grupos** (pestaña propia, separada de Chats): crear grupo, unirse con
  código y lista de mis grupos. Abrir un grupo lleva a su conversación
  (chat + agenda + llamadas, igual que antes) y al volver regresas a
  Grupos.
- **Amigos por ID único** `CF-XXXXXX`: buscar por ID exacto, solicitar,
  aceptar/rechazar, eliminar, presencia (en línea) y huella de seguridad de
  cada amigo con aviso ⚠ si su clave cambió desde la última vez vista
  (botón para marcarla verificada). Solo amigos pueden DM, llamarse y verse
  en línea; la presencia dentro de un grupo también solo muestra amigos
  (lo filtra el servidor).
- **Perfil**: foto de perfil (editor de recorte/zoom; se exporta JPEG
  cuadrado de 512px en el cliente antes de subir; se puede quitar),
  nombre, mi ID grande con copiar, mi huella, explicación E2EE. La foto se
  muestra en Perfil, Amigos, Chats, cabecera de la conversación, presencia
  y junto al autor en grupos, con avatar de iniciales como respaldo. Solo
  la ven amigos aceptados (el servidor responde 404 a quien no lo sea).
- **Admin** (solo `es_admin`): generar códigos de invitación con botón
  **Compartir invitación** (`navigator.share` si existe; si no, copia al
  portapapeles un texto solo con el código de invitación; el APK se
  comparte por WhatsApp u otro medio), aprobar/rechazar pendientes,
  desactivar/activar usuarios.
- **Chat E2EE** en DM y grupos: historial y mensajes en vivo por WS con
  reconexión automática (backoff 1s→30s), dedupe por id entre REST y WS.
  Si a un destinatario le falta clave pública, el envío se bloquea avisando
  quién es (nada se envía a medias ni en claro).
- **Multimedia cifrada, solo dentro de la app**: la foto/video/nota de voz se
  cifra antes de subir; en el chat hay **vista previa** (foto/video) que se
  descarga y abre en memoria al acercarse en pantalla (carga diferida) y al
  tocarla se ve completa en el visor interno. **No hay URL pública, ni abrir
  fuera, ni guardar en galería** (los documentos sí se pueden descargar ya
  abiertos, solo si el usuario toca «Descargar»).
- **Minimenu de anexar**: foto, video, cámara (`capture`), ubicación
  (mensaje cifrado con coordenadas; «Ver en mapa» abre el mapa solo si el
  usuario toca) y documento. Todo viaja con el mismo cifrado de archivos.
- **Nota de voz**: botón de micrófono, graba con `MediaRecorder`, se envía
  como archivo cifrado y se reproduce en el chat con duración.
- **Mensajes efímeros** por conversación (normales / 1 h / 24 h / 7 días):
  la expiración viaja como metadato para que el servidor borre las copias
  vencidas y también dentro del mensaje cifrado para que el cliente lo
  oculte al vencer, con marca discreta de cuánto falta. Límite honesto:
  quien ya lo vio o le tomó captura lo conserva.
- **Evento cercano en el chat**: si un evento de la conversación es en
  menos de 24 h, aparece un banner con cuenta regresiva que lleva a Agenda.
- **Foto de perfil con editor**: recorte con arrastre + zoom y guía
  circular antes de subir el JPEG de 512px.
- **Iconos Material** (SVG inline, sin CDN ni red) e indicadores simples
  («Descargando…» / «Subiendo…» con spinner).
- **Responsividad**: botones táctiles ≥44px, safe-areas, pantallas chicas,
  tablet/escritorio con ancho máximo y navegación lateral en ≥1024px.
- **Agenda en DM y en grupo**: crear/listar/borrar eventos con título y
  descripción cifrados; aviso visual + vibración + Notification al llegar
  `{tipo:"recordatorio"}` (se descifra la copia local para el aviso).
- **Llamada de audio WebRTC 1 a 1 entre amigos**: desde Amigos, desde el DM
  o desde la presencia del grupo; invitación entrante aceptar/rechazar,
  mute, colgar, duración, STUN público de Google. El audio va cifrado por
  WebRTC (DTLS-SRTP) entre dispositivos.

## Modelo de cifrado (src/crypto.js)

- **Identidad**: un par ECDH P-256 por usuario+servidor+dispositivo. La clave
  privada se guarda en **IndexedDB como CryptoKey no extraíble** (no se puede
  exportar ni leer desde JS, solo usar); la pública (JWK) se registra en el
  servidor (`POST /api/clave-publica`) para que otros cifren copias para ti.
  *Fallback*: si IndexedDB no está disponible o no acepta guardar CryptoKeys,
  se genera un par extraíble y el JWK privado se guarda en `localStorage`
  (menos seguro: cualquier script del origen podría leerlo; se usa solo para
  no perder la identidad —y con ella todo el historial— en cada recarga).
- **Clave de pareja**: `ECDH(mi_privada, pública_del_otro)` → HKDF-SHA-256
  (salt `chatfriend-v1`, info con los ids de la pareja ordenados) →
  AES-GCM-256. La copia para uno mismo usa ECDH con la propia clave pública.
- **Fan-out por destinatario**: cada mensaje/evento se cifra una vez por
  destinatario (en grupo, por miembro; en DM, para los dos), con IV aleatorio
  de 12 bytes por copia y AAD = contexto|autor|destinatario, con contextos
  `sala:{id}`, `dm:{min}:{max}`, `evento:sala:{id}`, `evento:dm:{min}:{max}`.
  Una copia no se puede reenviar a otra conversación ni atribuir a otro autor.
- **Archivos**: clave AES-GCM aleatoria por archivo cifra los bytes; la clave
  viaja dentro del plaintext cifrado de cada copia
  (`{tipo:"archivo", mime, nombre, claveArchivoB64, ivArchivoB64}`), así que
  ni el nombre ni el tipo de archivo los ve el servidor.
- **Huellas**: SHA-256 del SPKI de la clave pública, en hex agrupado. Las
  huellas conocidas se guardan en `localStorage` por servidor+usuario; si la
  clave de un amigo cambia, la UI avisa ⚠ hasta que la marcas verificada.
  Comparar huellas por otro canal detecta suplantación vía servidor.
- Si una copia no descifra (clave distinta), se muestra
  «🔒 No se pudo descifrar (clave distinta)» en vez de romper el chat.

## Limitaciones (a propósito, documentadas)

- **Perder el dispositivo = perder el historial.** La clave privada vive solo
  ahí; no hay respaldo ni recuperación. Al entrar en un dispositivo nuevo se
  genera una clave nueva, se registra (reemplaza la anterior) y la app avisa
  de que los mensajes anteriores no se podrán descifrar en ese dispositivo.
  **No hay multi-dispositivo**: una identidad activa por cuenta.
- **Sin Double Ratchet ni forward secrecy completo**: la clave de pareja es
  estable; si alguien compromete la clave privada de un dispositivo, puede
  descifrar todo el historial cifrado para esa clave (pasado y futuro hasta
  que la clave cambie). Tampoco hay *post-compromise security*.
- **Las capturas de pantalla no se pueden impedir.** La multimedia no se
  descarga ni se guarda, pero quien la ve puede fotografiar la pantalla o
  hacer captura; ninguna app web/Tauri puede evitarlo de forma fiable.
- **Metadatos visibles para el servidor**: quién habla con quién, cuándo,
  tamaños de archivo, miembros de grupo, fechas de eventos (necesarias para
  los recordatorios) y presencia. El contenido, no.
- **La foto de perfil no va cifrada E2EE**: a diferencia de mensajes y
  archivos, el servidor la almacena en claro (JPEG reducido) y la sirve
  solo al propio usuario y a sus amigos aceptados. No pongas una foto que
  no quieras que el servidor pueda ver.
- **Confianza inicial (TOFU)**: la primera clave que el servidor entrega de un
  amigo se acepta como suya; la protección real es comparar la huella por
  otro canal y marcarla verificada.
- Cerrar sesión **no borra** la identidad de IndexedDB (para que al volver en
  el mismo dispositivo el historial siga legible).

## Qué es esqueleto / falta

- **Audio en segundo plano Android**: el foreground service Kotlin está
  escrito (`android-fuente/CallForegroundService.kt`) y el JS ya invoca los
  comandos Tauri `start_call_service`/`stop_call_service`, pero esos comandos
  Rust solo loguean: falta el puente Rust→Kotlin (plugin Tauri propio o JNI).
  Detalle en los comentarios de `src-tauri/src/lib.rs` y del propio `.kt`.
- **TURN**: la app pide `GET /api/ice` antes de llamar (defecto: STUN
  de Google + TURN público de OpenRelay, solo pruebas). Para uso serio,
  coturn propio en `ICE_SERVERS_JSON` de Render.
- **Notificaciones sin FCM**: con la app viva (abierta o en segundo
  plano sin que Android la mate) avisa con el plugin de notificaciones
  de Tauri. Con la app cerrada no llega nada sin FCM; la solución real
  es el servicio persistente de la versión Kotlin.
- **Sin internet**: con sesión guardada se entra directo; conversaciones,
  amigos y últimos mensajes descifrados se ven desde la caché local, y
  los mensajes escritos offline se encolan y se envían al reconectar.
- **CSP desactivada** (`"csp": null` en `tauri.conf.json`): necesario porque
  el servidor es configurable en tiempo de ejecución (http/ws arbitrarios).
  Si el servidor queda fijo, conviene una CSP estricta.
- **HTTP en claro en Android**: con servidor `http://` hay que añadir
  `android:usesCleartextTraffic="true"` (nota en el snippet del manifest);
  WebCrypto y `getUserMedia` además exigen contexto seguro (https o
  localhost) en web.
- Iconos sin generar (ver `src-tauri/icons/README.md`).

## Actualización automática

Al entrar, la app consulta `GET /api/version` en el servidor en
silencio; si hay una versión mayor con URL de descarga, avisa y en
Perfil aparece el botón "Descargar actualización", que abre el APK
en el navegador del sistema para que Android lo instale encima
(misma llave de firma, sin perder datos). También hay botón "Buscar
actualización" manual en Perfil. La versión propia es la constante
`VERSION_APP` en `src/main.js` y debe coincidir con `version` en
`src-tauri/tauri.conf.json`: súbelas en cada release.


## v0.5.0

Atrás del SO por capas, info del chat con multimedia compartida y
permiso de descarga de todos, perfil desde la cabecera, previa de
archivo con ajuste/texto/efímero, apariencia (fondo, burbujas,
transparencia, difuminado) guardada en el dispositivo, stickers
cerrables y diagnóstico de llamada en Perfil con prueba ICE.
