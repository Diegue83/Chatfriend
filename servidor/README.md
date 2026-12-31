# servidor-mensajeria

Servidor Rust (axum 0.8 + tokio; Postgres de Neon con `DATABASE_URL`
o SQLite vía rusqlite sin ella) de Chatfriend:
cuentas con acceso limitado, conversaciones privadas 1 a 1 entre amigos
aceptados y chats grupales (salas), todo con **cifrado extremo a extremo
(E2EE) por fan-out**: el cliente cifra una copia por destinatario y el
servidor solo guarda y difunde `iv` + `ciphertext` opacos. Incluye
archivos cifrados, mensajes efímeros (con expiración que el servidor
hace cumplir borrando copias y blob), eventos cifrados con
recordatorio (en grupo o en DM) y señalización WebRTC para llamadas
solo entre amigos.

## Modelo de seguridad

### Lo que el servidor NO ve

- El texto de ningún mensaje: no hay columna de texto plano en la BD.
  Cada mensaje guarda una fila en `copias_mensaje` por destinatario con
  su `iv`/`ciphertext`; el servidor no tiene ninguna clave privada.
- El contenido, nombre, mime ni tipo de los archivos: en disco va un
  blob cifrado opaco con nombre aleatorio `.bin`. La clave del archivo
  y sus metadatos viajan dentro del plaintext de cada copia del mensaje
  tipo `"archivo"`. El servidor no clasifica el blob ni valida
  extensión/content-type: foto, vídeo, **nota de voz (audio)**,
  **documento** o lo que sea son el mismo blob opaco (solo tamaño,
  máx. 50 MB, y autorización). Igual con el plaintext de un mensaje
  `"texto"`: puede llevar texto, una **ubicación**, etc.; el servidor
  solo ve ciphertext.
- El título ni la descripción de los eventos: van cifrados en
  `copias_evento`. El servidor solo usa `fecha_hora` y la conversación
  para disparar el recordatorio.
- Las claves privadas: nunca salen del dispositivo. El servidor solo
  guarda la clave pública (JWK en JSON, string opaco) que cada usuario
  publica en `POST /api/clave-publica` para que los demás le cifren.

### Lo que el servidor SÍ ve (metadatos)

Nombres de usuario y de sala, códigos públicos e invitaciones, quién es
amigo de quién, quién pertenece a qué sala, quién escribió a quién y
cuándo, cuándo expira un mensaje efímero, fechas/horas de eventos,
tamaños de archivo, claves públicas y
**la foto de perfil** (JPEG sin cifrar E2EE, solo servida al propio
usuario y a amigos aceptados).
Es decir: el contenido está cifrado, pero el grafo social y los tiempos
no. Tenlo en cuenta antes de desplegarlo en un hosting ajeno.

### Reglas que el servidor valida siempre

- **Acceso limitado**: solo usuarios `aprobado` usan la API y el WS.
  Un `pendiente` con token válido solo puede consultar `GET /api/yo`.
  `rechazado`/`desactivado` no pueden ni entrar (403 en login).
- **Privacidad entre usuarios**: nadie ve a otros usuarios sin tener
  su código CF exacto. No hay directorio ni búsqueda por nombre, y
  las vistas de otros usuarios (`UsuarioReducido`: miembros de sala,
  amigos, solicitudes, avisos WS de amistad) no incluyen su
  `codigo_publico`, `estado` ni `es_admin`; `GET /api/conversaciones`
  tampoco lleva el CF del amigo. El `Usuario` completo solo viaja
  para uno mismo y en el panel del admin. La presencia (en línea)
  solo se revela entre amigos aceptados, también dentro de grupos.
- **Fan-out exacto**: en cada mensaje/evento/archivo, el conjunto de
  destinatarios de `copias` debe ser exactamente los miembros actuales
  de la sala (autor incluido, con copia para sí mismo) o exactamente
  `{autor, amigo}` en DM. Ni copias para terceros ni miembros sin copia.
- **Historial por copia**: solo ves mensajes/eventos de los que tienes
  copia. Quien entra tarde a un grupo no ve lo anterior (nadie cifró
  una copia para él) y tampoco puede descargar archivos anteriores.
- **Archivos sin URLs públicas**: no existe `/archivos/{nombre}`. La
  descarga exige Bearer y ser el autor o tener copia del mensaje que
  adjunta el archivo; si no, 404 (igual que si no existiera).
- **Efímeros que expiran de verdad en el servidor**: vencido el plazo,
  el historial nunca devuelve el mensaje y su archivo responde `404`,
  aunque la limpieza física (copias + blob) aún no haya pasado; la
  limpieza corre al arrancar, cada 30 s y al servir historial, y avisa
  por WS con `mensaje_expirado` a quien tenía copia.
- **Solo amigos**: DM, eventos en DM, llamadas (`senal`) y presencia
  (verse en línea) exigen amistad aceptada. Compartir sala no basta
  para llamarse ni para saber si el otro está conectado: la presencia
  de sala se difunde personalizada por receptor.
- **Desactivar corta todo**: se borran las sesiones del usuario, se le
  cierran los WebSocket abiertos y cada mensaje WS revalida el estado.

### Límites honestos del modelo

- La clave pública la sirve el servidor: un servidor malicioso podría
  sustituirla y leer lo que te cifren a partir de ahí (ataque MITM
  clásico sin verificación de claves). Para mitigarlo, los clientes
  deberían mostrar la huella de la clave y permitir verificarla fuera
  de banda; el servidor no puede resolver eso solo.
- La señalización WebRTC (`senal.datos`) viaja en claro por el servidor
  (SDP/ICE): el contenido de la llamada lo cifra WebRTC (DTLS-SRTP),
  pero el servidor ve IPs y metadatos de la llamada.
- Las sesiones no caducan y no hay endpoint de logout.
- CORS permisivo para desarrollo.
- **Efímero ≠ imposible de conservar**: el servidor borra sus copias y
  el blob al vencer, pero no puede borrar lo que un cliente ya
  descifró, cacheó, capturó o reenvió antes. Y el borrado físico puede
  tardar hasta el siguiente ciclo de limpieza (30 s con el servidor en
  marcha; si está apagado, hasta que arranque): en ese intervalo el
  ciphertext/blob sigue en disco/BD, aunque ya no se sirve a nadie.

## Ejecutar

```sh
cargo run --release
# o, tras compilar: ./target/release/servidor-mensajeria
```

Escucha en `0.0.0.0:$PORT` (Render inyecta `PORT`; sin esa variable usa
8080). Variables de entorno opcionales:

| Variable        | Defecto         | Descripción                                                                 |
| --------------- | --------------- | --------------------------------------------------------------------------- |
| `PORT`          | `8080`          | Puerto de escucha                                                           |
| `DATABASE_URL`  | _(sin poner)_   | Connection string de Postgres (Neon, `postgres://...?sslmode=require`). Si está, todo persiste ahí, blobs en `archivos.datos` (BYTEA). Secreto de runtime de Render; el de migraciones de GitHub Actions es `NEON_DATABASE_URL` (ver `migraciones/README.md`) |
| `DATABASE_PATH` | `mensajeria.db` | Archivo SQLite si no hay `DATABASE_URL` (se crea solo)                      |
| `UPLOADS_DIR`   | `uploads`       | Carpeta de blobs cifrados en modo SQLite                                    |
| `BORRAR_TRAS_ENTREGA` | `false`   | Política futura de borrar mensajes tras entrega: preparada pero DESACTIVADA; en `true` solo avisa por log y no borra nada hasta aprobar su impacto en el historial |
| `ADMIN_USUARIO` | _(sin poner)_   | Nombre del admin sembrado desde el entorno (con `ADMIN_CLAVE`). Sin `ADMIN_CLAVE` no se siembra ni se promueve a nadie |
| `ADMIN_CLAVE`   | _(sin poner)_   | Contraseña de ese admin. Con `ADMIN_USUARIO`, en cada arranque la cuenta se crea si no existe o se actualiza (clave incluida) si ya existe: persiste aunque el disco de Render se borre, sin registrarla a mano |
| `ICE_SERVERS_JSON` | _(sin poner)_ | Array JSON de `iceServers` WebRTC para `GET /api/ice`. Sin poner: STUN de Google + TURN público de OpenRelay (pruebas) |

**Admin persistente en Render**: pon `ADMIN_USUARIO=Diegue` y
`ADMIN_CLAVE` con tu contraseña en las variables de entorno del
servicio (nunca en el repo). Al arrancar, el servidor crea esa
cuenta como admin aprobada o, si ya existe con otra clave, la
actualiza a la del entorno. Así no hay que registrarla tras cada
borrado del disco efímero.

## Objetos

```jsonc
// Usuario (completo: solo para uno mismo y en el panel del admin)
{ "id": 1, "nombre": "Diego", "codigo_publico": "CF-7K2QX9",
  "estado": "pendiente" | "aprobado" | "rechazado" | "desactivado",
  "es_admin": false, "clave_publica": "<JWK JSON como string>" | null,
  "tiene_foto": false }

// UsuarioReducido (vista de OTROS usuarios: miembros de sala, amigos,
// solicitudes, avisos WS). Sin codigo_publico —nadie obtiene el ID CF
// de otro si esa persona no se lo compartió—, sin estado ni es_admin.
{ "id": 2, "nombre": "Ana", "clave_publica": "<JWK>" | null,
  "tiene_foto": true }

// Sala (grupo)
{ "id": 1, "nombre": "Familia", "codigo": "ABC234" }

// MensajeCifrado: siempre lleva MI copia (iv/ciphertext propios).
// En grupo: sala_id con valor, dm_con null. En DM: sala_id null,
// dm_con = id del otro usuario desde mi punto de vista.
// expira_en: null si no es efímero; si lo es, instante UTC en que el
// servidor lo borra (el cliente debería ocultarlo entonces sin
// esperar al aviso WS).
{ "id": 10, "sala_id": 1, "dm_con": null, "autor_id": 2,
  "autor_nombre": "Ana", "tipo": "texto" | "archivo",
  "archivo_id": null, "iv": "<base64>", "ciphertext": "<base64>",
  "creado_en": "2026-12-30T20:00:00+00:00",
  "expira_en": null | "2026-12-31T20:00:00.000Z" }

// EventoCifrado: igual, con mi copia; sala_id/dm_con según conversación.
{ "id": 3, "sala_id": null, "dm_con": 2,
  "fecha_hora": "2026-12-31T20:00:00-06:00", "creado_por": 1,
  "creado_en": "...", "iv": "<base64>", "ciphertext": "<base64>" }

// Copia (lo que manda el cliente en el array "copias")
{ "destinatario_id": 2, "iv": "<base64>", "ciphertext": "<base64>" }
```

Límites de las copias: máximo 500 destinatarios, `iv` base64 de hasta
128 caracteres, `ciphertext` base64 de hasta 64 KB por copia. Se acepta
base64 estándar y url-safe. Los códigos (`CF-…`, `INV-…`, código de
sala) se comparan sin distinguir mayúsculas.

## API

Autenticación: `Authorization: Bearer <token>` en todo salvo
`/api/salud`, `/api/registro` y `/api/login`. En WebSocket el token va
en la query: `/ws?token=...`. Errores siempre como `{ "error": "..." }`
en español. Salvo el registro (201), las respuestas de éxito son 200.

### Cuentas y acceso

- `GET /api/salud` → `{ok:true}`
- `POST /api/registro {nombre, clave, codigo_invitacion?}` →
  `201 {token, usuario}`; `409` si el nombre existe (sin distinguir
  mayúsculas); clave mínima 4 caracteres. Reglas de estado inicial:
  - Nadie se registra como admin desde la app si ya existe un admin
    o hay `ADMIN_USUARIO` configurado: el admin se siembra desde el
    entorno. Solo sin variables y con la BD vacía, el primer
    registro queda `aprobado` + admin (bootstrap).
  - Con `codigo_invitacion` válido y sin usar → `aprobado` y el código
    se consume (un solo uso). Código inválido o ya usado → `400`
    (también si eras el primero/admin).
  - Sin código → `pendiente`, a la espera de aprobación del admin.
  - En todos los casos se genera el `codigo_publico` (`CF-XXXXXX`,
    único, inmutable) y se devuelve token: el pendiente puede entrar a
    consultar su estado, pero nada más.
- `POST /api/login {nombre, clave}` → `{token, usuario}`; `401` si
  falla; el pendiente sí entra (token limitado); `rechazado` y
  `desactivado` → `403` aunque la clave sea correcta.
- `GET /api/yo` → mi `Usuario`. Vale también para pendientes.
- `POST /api/clave-publica {clave_publica}` → mi `Usuario` actualizado.
  Solo aprobados. `clave_publica` es el JWK en JSON como string opaco
  (máx. ~2 KB; se valida que parsea como JSON).
- `POST /api/foto-perfil {foto_base64}` → mi `Usuario` actualizado.
  Pone/cambia mi foto de perfil: JPEG en base64 (el cliente la reduce
  a máx. 512px; el servidor exige cabecera JPEG y máx. 512 KB).
  `foto_base64: null` o vacío la quita. **La foto NO va cifrada E2EE**
  como los mensajes: se guarda en la columna `foto_perfil` y solo se
  sirve al propio usuario y a amigos aceptados.
- `GET /api/usuarios/{id}/foto` → JPEG de la foto de ese usuario.
  Solo yo mismo o un amigo aceptado; para cualquier otro, o si no
  tiene foto, `404` sin revelar si existe. Sin URLs públicas.

### Admin (solo `es_admin`)

- `POST /api/admin/invitaciones` → `{codigo:"INV-XXXXXX"}` de un solo uso.
- `GET /api/admin/usuarios` → `[Usuario]` en orden de registro.
- `POST /api/admin/usuarios/{id}/aprobar` → `Usuario`. Pendiente o
  rechazado → aprobado (si ya estaba aprobado, sin cambio; si está
  desactivado, `400`: usa activar).
- `POST /api/admin/usuarios/{id}/rechazar` → `Usuario`. Solo
  pendientes (`400` si no); se borran sus sesiones.
- `POST /api/admin/usuarios/{id}/desactivar` → `Usuario`. No puedes
  desactivarte a ti mismo (`400`); se borran sus sesiones y se le
  cierran los WebSocket.
- `POST /api/admin/usuarios/{id}/activar` → `Usuario`. Desactivado →
  aprobado (si ya estaba aprobado, sin cambio; pendiente/rechazado →
  `400`: usa aprobar).

### Amigos

- `GET /api/usuarios/buscar?codigo=CF-XXXXXX` →
  `{usuario:{id,nombre,codigo_publico,clave_publica},
    relacion:"ninguna"|"amigos"|"enviada"|"recibida"}`.
  Solo coincidencia exacta del código público, solo usuarios aprobados,
  nunca uno mismo; en cualquier otro caso `404` sin revelar si existe.
  No hay búsqueda por nombre ni listado de gente. El código viaja en la
  respuesta porque quien busca ya lo tecleó; sin foto (aún no son
  amigos).
- `POST /api/amigos/solicitar {codigo_publico}` →
  `{ok:true, estado:"pendiente"|"aceptada"}`. Si el otro ya te había
  solicitado, se acepta automáticamente (`"aceptada"`). Repetir es
  idempotente. Avisa por WS a la otra parte con `{tipo:"amistad",...}`.
- `GET /api/amigos` →
  `{amigos:[UsuarioReducido + en_linea],
    recibidas:[{solicitud_id, usuario:UsuarioReducido}],
    enviadas:[{solicitud_id, usuario:UsuarioReducido}]}`.
  `en_linea` solo se revela entre amigos aceptados. Nadie recibe aquí
  el `codigo_publico` de otro.
- `POST /api/amigos/{solicitud_id}/aceptar` → `{ok:true}`. Solo el
  destinatario de la solicitud. Avisa por WS al solicitante.
- `POST /api/amigos/{solicitud_id}/rechazar` → `{ok:true}`. Solo el
  destinatario; borra la solicitud (se puede volver a pedir) y no avisa.
- `DELETE /api/amigos/{usuario_id}` → `{ok:true}`. Elimina la amistad
  (o cancela una solicitud pendiente con ese usuario); idempotente.

### Conversaciones

- `GET /api/conversaciones` → lista propia mezclando DM y grupos,
  ordenada por actividad reciente descendente:
  ```jsonc
  [{ "tipo": "dm",    "id": 2, "nombre": "Ana", "codigo": null,
     "tiene_foto": true, "en_linea": true,
     "ultimo_mensaje_en": "2026-12-30T20:00:00+00:00" },
   { "tipo": "grupo", "id": 1, "nombre": "Familia", "codigo": "ABC234",
     "tiene_foto": false, "en_linea": null,
     "ultimo_mensaje_en": null }]
  ```
  En DM, `id` es el `usuario_id` del amigo; en grupo, el `sala_id`.
  Incluye DM con todos los amigos aceptados aunque aún no haya mensajes
  (`ultimo_mensaje_en: null`, al final) y todos los grupos donde soy
  miembro. La actividad es el último mensaje del que tengo copia y
  que no ha expirado.

### Salas (grupos)

- `POST /api/salas {nombre}` → `{id, nombre, codigo}` (código de 6
  caracteres sin ambiguos). Solo aprobados.
- `POST /api/salas/unirse {codigo}` → la sala; `404` si el código no
  existe. Unirse dos veces no es error. Un miembro nuevo no ve el
  historial anterior a su entrada.
- `GET /api/salas` → mis salas.
- `GET /api/salas/{id}/miembros` → `[UsuarioReducido]` (solo miembros).
  Incluye la clave pública de cada uno para cifrarle su copia, pero
  **no su `codigo_publico`**: compartir grupo no revela el ID CF de
  nadie.

### Mensajes cifrados

- `POST /api/salas/{id}/mensajes {copias:[Copia], expira_en?,
  duracion_segundos?}` → `MensajeCifrado` con mi copia. Exige ser
  miembro y que los destinatarios sean exactamente los miembros
  actuales (yo incluido). Difunde por WS a cada destinatario su copia:
  `{tipo:"mensaje", mensaje}` (el `mensaje` lleva `expira_en`).
- `POST /api/dm/{usuario_id}/mensajes {copias:[Copia], expira_en?,
  duracion_segundos?}` → igual, pero exige amistad aceptada y
  destinatarios exactamente `{yo, amigo}`.
- `GET /api/salas/{id}/mensajes` → `[MensajeCifrado]` solo con mi
  copia, en orden de envío, **sin mensajes expirados**. Solo miembros
  (`403` si no, `404` si la sala no existe).
- `GET /api/dm/{usuario_id}/mensajes` → `[MensajeCifrado]` del DM, solo
  mis copias, sin expirados. Exige amistad aceptada.

#### Mensajes efímeros (expiración)

Opcional en los dos POST de mensajes y en los dos de archivos (abajo).
Se manda **solo uno** de los dos campos, o ninguno (sin expiración,
como siempre: los clientes actuales no notan cambio):

- `duracion_segundos` (entero, **recomendado**): segundos de vida desde
  que el servidor acepta el mensaje —manda el reloj del servidor, no
  el del cliente—. En JSON va como número; en multipart, como campo de
  texto. Rango: 1 a 31 536 000 (365 días).
- `expira_en` (string ISO 8601): instante futuro de borrado, p. ej.
  `"2026-12-31T20:00:00Z"` (con zona, `...-06:00`, también vale; se
  normaliza a UTC). Máximo 365 días en el futuro.

Mandar ambos, una duración fuera de rango o un `expira_en` pasado o
inválido → `400`. La expiración es **por mensaje**: todas las copias
vencen a la vez. El `MensajeCifrado` devuelto y difundido trae
`expira_en` ya normalizado (`"2026-12-31T20:00:00.000Z"` o `null`),
para que el cliente programe ocultarlo.

Al vencer: el historial deja de devolverlo y `GET /api/archivos/{id}`
responde `404` de inmediato (filtro en la propia consulta); la
limpieza física —borrar copias, fila del mensaje y, si ya ningún
mensaje adjunta ese archivo, su registro y su blob de disco— corre al
arrancar el servidor, cada 30 s y antes de servir un historial, y
avisa por WS a cada destinatario que tenía copia con
`{tipo:"mensaje_expirado", mensaje_id, sala_id, dm_con, expira_en}`
(`dm_con` desde el punto de vista del receptor; `null` en grupo).
Quien esté desconectado no recibe el aviso, pero al reconectar el
historial ya no trae el mensaje. `ultimo_mensaje_en` de
`GET /api/conversaciones` tampoco cuenta expirados.

### Archivos cifrados

- `POST /api/salas/{id}/archivos` y `POST /api/dm/{usuario_id}/archivos`
  multipart con campo `archivo` (blob cifrado, máx. 50 MB, `413` si se
  pasa; vacío → `400`), campo `copias` (string JSON con el array de
  copias; su plaintext lleva la clave del archivo, mime, nombre, etc.)
  y, opcionalmente, campo de texto `expira_en` **o**
  `duracion_segundos` para hacerlo efímero (mismas reglas que en
  mensajes; la duración cuenta desde que el servidor acepta la
  subida). El servidor **no valida tipo**: foto, vídeo, nota de voz
  (audio), documento o cualquier blob vale igual —no mira extensión,
  nombre ni content-type del campo—; la clase real y sus metadatos
  (mime, duración de la nota de voz…) viajan en el plaintext de las
  copias. Mismas reglas de membresía/amistad y fan-out exacto que los
  mensajes. Crea el mensaje tipo `"archivo"`, difunde personalizado y
  devuelve mi `MensajeCifrado` (con `archivo_id` y `expira_en`).
- `GET /api/archivos/{id}` con Bearer obligatorio → el blob cifrado
  como `application/octet-stream` con `Cache-Control: no-store`. Solo
  si soy el autor o tengo copia del mensaje de ese archivo **y ese
  mensaje no ha expirado**; si no, `404`. No hay ninguna ruta pública
  de archivos.

### Eventos cifrados

- `GET /api/salas/{id}/eventos` → `[EventoCifrado]` solo con mi copia,
  ordenados por `fecha_hora`. Solo miembros.
- `POST /api/salas/{id}/eventos {fecha_hora, copias}` → mi
  `EventoCifrado`; destinatarios = miembros exactos; difunde
  `{tipo:"evento", evento}` personalizado.
- `GET /api/dm/{usuario_id}/eventos` → `[EventoCifrado]` del DM, solo
  mis copias. Exige amistad.
- `POST /api/dm/{usuario_id}/eventos {fecha_hora, copias}` → mi
  `EventoCifrado` (con `sala_id:null` y `dm_con`); destinatarios
  exactamente `{yo, amigo}`; difunde igual.
- `DELETE /api/eventos/{id}` → `{ok:true}`; solo quien lo creó (`403`
  si no); borra también las copias.
- `fecha_hora` en ISO 8601 (con zona, p. ej. `2026-12-31T20:00:00-06:00`;
  sin zona se interpreta UTC). Es el único dato del evento que el
  servidor entiende: lo usa para el recordatorio.

## WebSocket

`/ws?token=<token>`, solo usuarios aprobados (pendiente/rechazado/
desactivado → `403` en el handshake; token inválido → `401`). Mensajes
JSON. Los mensajes de chat no se envían por WS: van por REST cifrados y
el servidor los difunde por aquí, cada quien con su copia.

Entrantes (del cliente):

- `{tipo:"entrar_sala", sala_id}` → difunde la presencia de la sala
  (personalizada, ver abajo). Exige ser miembro.
- `{tipo:"senal", para, sala_id?, datos}` → señalización WebRTC e
  invitaciones de llamada; `datos` es libre
  (`{clase:"invitacion"|"aceptar"|"rechazar"|"colgar"|"offer"|"answer"|"ice", ...}`).
  Exige amistad aceptada entre ambos; si viene `sala_id`, además ambos
  deben ser miembros de esa sala.

Salientes (del servidor):

- `{tipo:"mensaje", mensaje:MensajeCifrado}` con **mi** copia, al
  enviarse un mensaje/archivo en una conversación mía (también como eco
  de los míos). Si es efímero, `mensaje.expira_en` trae cuándo vence.
- `{tipo:"mensaje_expirado", mensaje_id, sala_id, dm_con, expira_en}`
  cuando un mensaje efímero del que tenía copia vence y el servidor lo
  borra: el cliente debe quitarlo de pantalla/caché. `sala_id` con
  valor y `dm_con` null en grupo; al revés en DM. Es un aviso, no la
  garantía: si estabas desconectado no llega, pero el historial ya no
  devuelve el mensaje.
- `{tipo:"presencia", sala_id, usuarios:[{id,nombre}]}` con los
  miembros conectados **que son mis amigos**, más yo. Cada receptor
  recibe una lista distinta. Se difunde al entrar a la sala y cuando
  alguien se desconecta.
- `{tipo:"presencia_amigos", usuario_id, en_linea}` cuando un amigo
  mío se conecta (primera conexión) o se desconecta (última). Solo lo
  reciben sus amigos.
- `{tipo:"senal", de, de_nombre, sala_id, datos}` (`sala_id` null si la
  llamada es DM directo).
- `{tipo:"evento", evento:EventoCifrado}` con mi copia al crearse un
  evento en una conversación mía (grupo o DM; incluye `sala_id` y
  `dm_con`).
- `{tipo:"recordatorio", evento:EventoCifrado}` con mi copia cuando un
  evento empieza en ≤15 minutos (revisión cada 60 s; si el servidor
  estuvo apagado, avisa tarde dentro de los 15 min siguientes y después
  lo marca en silencio).
- `{tipo:"amistad", estado:"pendiente"|"aceptada", usuario}` cuando
  alguien me pide amistad o acepta la mía (directa o automáticamente).
- `{tipo:"error", error}` solo a quien originó el problema (p. ej.
  destino de `senal` no conectado, o intentar mandar un mensaje de
  texto por WS).

## Migración desde el prototipo

Al arrancar, `crear_esquema` detecta con `PRAGMA table_info` una BD del
prototipo y la adapta:

- `usuarios` gana `codigo_publico`, `estado`, `es_admin`,
  `clave_publica` y `foto_perfil` (BLOB, foto de perfil) si faltan.
  La de `foto_perfil` es una migración aditiva compatible con una BD
  ya en uso (p. ej. la de Render con usuarios registrados): la columna
  nace en NULL y nadie pierde su cuenta. A cada usuario existente se le genera un
  `codigo_publico` único, quedan como `aprobado` y el primero (menor
  id) queda admin.
- `mensajes` gana `expira_en` (mensajes efímeros) si falta: migración
  aditiva compatible con una BD ya en uso (p. ej. la de Render); la
  columna nace en NULL, es decir, los mensajes existentes no expiran.
- Las tablas viejas `mensajes`/`eventos` guardaban texto plano: si se
  detectan, **se eliminan con su historial en claro** y se crean las
  nuevas cifradas (`mensajes` + `copias_mensaje`, `eventos` +
  `copias_evento`, `archivos`, `invitaciones_registro`, `amistades`).
  Es pre-despliegue: ese historial se pierde a propósito, porque no se
  puede cifrar retroactivamente sin las claves de los clientes. Los
  blobs viejos en `uploads/` quedan huérfanos y ya no se sirven (la
  ruta pública desapareció); se pueden borrar a mano.

## Notas de diseño

- Todo el SQL vive en `src/db.rs` (funciones por entidad que reciben
  `&Conexion`); los handlers no escriben SQL. `Conexion` es una capa
  propia con dos motores: Postgres síncrono (crate `postgres` + TLS)
  si hay `DATABASE_URL`, SQLite si no. El SQL se escribe una vez con
  placeholders `?N` (se traducen a `$N` en Postgres), booleanos
  `TRUE`/`FALSE` y parámetros tipados; los ids salen de
  `last_insert_rowid` o `RETURNING id` según el motor.
- En Render el disco es efímero: con `DATABASE_URL` (Neon) cuentas,
  historial y blobs persisten fuera; sin ella, SQLite + `uploads/`
  se pierden en cada despliegue/reinicio. Ojo al límite gratuito de
  Neon (~0.5 GB, blobs incluidos). Y ojo con el E2EE: si la BD se
  pierde, los ciphertext se pierden con ella; las claves privadas
  viven en los dispositivos, así que sin respaldo del cliente no
  hay recuperación. Esquema versionado con Flyway y guía completa
  en `migraciones/README.md`.
- Una sola conexión tras un `Mutex`: suficiente a esta escala y sin
  bloqueos durante `.await`. Si Neon cierra la conexión por
  inactividad, la siguiente operación fuera de transacción
  reconecta y reintenta una vez. Las comprobaciones de invitación/
  fan-out y la inserción van bajo el mismo bloqueo o en transacción.

## Actualización automática: GET /api/version

Endpoint público que anuncia la versión más reciente de la app:

```json
{ "version": "0.6.0", "url_descarga": "https://…/chatfriends.apk", "notas": "Qué cambió" }
```

Se controla con variables de entorno, sin tocar código ni la BD:

- `VERSION_APP`: versión publicada (defecto `0.6.0`).
- `URL_APK`: enlace directo y público al APK (defecto vacío: el
  cliente no ofrece actualización).
- `NOTAS_VERSION`: texto corto de novedades (defecto vacío).

Flujo para publicar: compila el APK release firmado con la llave
fija, súbelo a un lugar descargable sin sesión (GitHub Release
público u otro hosting; el repo es privado), y actualiza las tres
variables en Render. El cliente compara con su versión y ofrece la
descarga; Android instala encima al ser la misma firma.

## Llamadas: GET /api/ice

Devuelve `{ "iceServers": [...] }` para `RTCPeerConnection` (solo
usuarios aprobados). Sin `ICE_SERVERS_JSON`: STUN de Google + TURN
público de OpenRelay (`openrelay.metered.ca`, credenciales públicas)
para atravesar NAT simétrico/CGNAT. OpenRelay es solo para pruebas
(compartido, sin garantías); para uso serio monta coturn propio y
pon su lista en `ICE_SERVERS_JSON`.

## Estados del mensaje y stickers (v0.4.0)

- `copias_mensaje.entregado_en` / `leido_en` (migración aditiva).
  Entregado: el destinatario lo recibió por WS o descargó el historial.
  Leído: `POST /api/salas/{id}/leidos` o `POST /api/dm/{id}/leidos` al
  abrir la conversación. El autor recibe por WS
  `{tipo:"estado_mensaje", mensaje_id, estado, entregados, leidos,
  destinatarios}` y su vista del mensaje trae `estado`
  (`enviado|entregado|leido`) + conteos; para los demás `estado` es
  `null`. En grupo, entregado/leído exige a todos los demás. Chat
  consigo mismo: leído inmediato.
- Stickers: sin cambios de servidor. El emoji viaja cifrado en el
  plaintext (`{tipo:"sticker", emoji}`) y el de foto como blob opaco
  cifrado igual que cualquier archivo (`esSticker` en el plaintext).


## Admin de entorno, descarga y llamada (v0.5.0)

- **Admin solo desde entorno**: con `ADMIN_USUARIO` + `ADMIN_CLAVE`
  la cuenta se crea/actualiza admin aprobada en cada arranque y no se
  puede desactivar ni rechazar desde el panel. Registrarse desde la
  app nunca da admin si ya existe uno o hay `ADMIN_USUARIO`
  configurado. Sin variables y con la BD vacía, el primer registro
  queda admin (bootstrap, para no dejar la instalación sin gobierno).
  Con `ADMIN_USUARIO` pero sin `ADMIN_CLAVE` no se siembra a nadie.
- **Permiso de descarga de ambos**: tabla `permisos_descarga`
  (usuario + conversación `dm:<min>:<max>` / `sala:<id>`).
  `GET|POST /api/dm/{id}/permiso-descarga` y
  `GET|POST /api/salas/{id}/permiso-descarga` devuelven
  `{mi_permiso, todos, faltan, propietarios}`. En grupo, `todos`
  exige a todos los miembros actuales. `GET /api/archivos/{id}`
  sigue sirviendo para ver dentro de la app; con `?descargar=1`
  exige `todos` y si no, `403`.
- **Efímeros en multimedia**: la subida multipart ya aceptaba
  `duracion_segundos`; la limpieza borra copias y blob al vencer y
  la descarga filtra vencidos. La v0.5.0 lo expone en la
  previsualización antes de enviar.
- **Llamada**: `GET /api/ice` sin cambios de contrato; el cliente
  registra diagnóstico (candidatos, errores ICE, ruta elegida) y
  reintenta con ICE restart. OpenRelay sigue siendo solo pruebas.

## Postgres en Neon + Flyway (v0.6.0)

- Con `DATABASE_URL` (connection string de Neon con
  `sslmode=require`) todo persiste en Postgres: tablas, foto de
  perfil y blobs multimedia (`archivos.datos` BYTEA). Sin ella,
  SQLite + disco como siempre. API y cliente sin cambios.
- El esquema se versiona con Flyway en `migraciones/`
  (`V1__initial_schema.sql`) y lo aplica el workflow
  `.github/workflows/database-migrations.yml` (manual o al tocar
  las migraciones en `main`) con el secreto `NEON_DATABASE_URL`,
  separado del `DATABASE_URL` de runtime en Render. El servidor
  además crea el esquema al arrancar (`IF NOT EXISTS`) como red de
  seguridad; ambos deben coincidir.
- Límite gratuito de Neon: ~0.5 GB de almacenamiento, blobs
  incluidos (cada archivo puede pesar hasta 50 MB).
- `BORRAR_TRAS_ENTREGA=false` por defecto: la política de borrar
  mensajes tras confirmar entrega (y expirar no entregados) está
  preparada pero desactivada; activarla rompería el historial
  recuperable desde el servidor y requiere aprobación previa. La
  expiración de efímeros existente no cambia.
- Guía completa (arquitectura, diagrama, tablas, secretos,
  migraciones nuevas, restauración PITR/branch, seguridad):
  `migraciones/README.md`.
