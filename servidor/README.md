# servidor-mensajeria

Servidor Rust (axum 0.8 + tokio + SQLite vía rusqlite) del prototipo de
mensajería: cuentas con token, salas con código de invitación, mensajes en
tiempo real por WebSocket, subida de fotos/videos, eventos con recordatorio
y señalización WebRTC para llamadas.

## Ejecutar

```sh
cargo run --release
# o, tras compilar: ./target/release/servidor-mensajeria
```

Escucha en `0.0.0.0:$PORT` (Render inyecta `PORT`; sin esa variable usa
8080). Variables de entorno opcionales:

| Variable        | Defecto         | Descripción                    |
| --------------- | --------------- | ------------------------------ |
| `PORT`          | `8080`          | Puerto de escucha              |
| `DATABASE_PATH` | `mensajeria.db` | Archivo SQLite (se crea solo)  |
| `UPLOADS_DIR`   | `uploads`       | Carpeta de archivos subidos    |

## API

Autenticación: `Authorization: Bearer <token>` en todo salvo
`/api/salud`, `/api/registro`, `/api/login` y `/archivos/<nombre>`
(las etiquetas `<img>`/`<video>` no pueden mandar headers; los nombres en
disco son aleatorios). En WebSocket el token va en la query: `/ws?token=...`.
Errores siempre como `{ "error": "..." }`.

- `GET /api/salud` → `{ok:true}`
- `POST /api/registro {nombre, clave}` → `201 {token, usuario:{id,nombre}}`; `409` si el nombre existe (sin distinguir mayúsculas). Clave mínima: 4 caracteres.
- `POST /api/login {nombre, clave}` → `{token, usuario}`; `401` si falla.
- `POST /api/salas {nombre}` → `{id, nombre, codigo}` (código de 6 caracteres).
- `POST /api/salas/unirse {codigo}` → la sala; `404` si el código no existe. Unirse dos veces no es error.
- `GET /api/salas` → salas del usuario.
- `GET /api/salas/{id}/mensajes` → historial (solo miembros; `403` si no, `404` si la sala no existe). En mensajes de archivo, `texto` es `""`; en mensajes de texto, `archivo_url`/`archivo_tipo` son `null`.
- `POST /api/salas/{id}/archivos` multipart, campo `archivo` → mensaje creado. Solo jpg/png/gif/webp/mp4/webm/mov (por extensión y content-type), máximo 50 MB (`413` si se pasa).
- `GET /archivos/{nombre}` → el archivo, con su content-type.
- `GET /api/salas/{id}/eventos` → eventos ordenados por fecha.
- `POST /api/salas/{id}/eventos {titulo, descripcion?, fecha_hora}` → evento creado y difundido por WS. `fecha_hora` en ISO 8601 (con zona, p. ej. `2026-12-31T20:00:00-06:00`; sin zona se interpreta UTC).
- `DELETE /api/eventos/{id}` → `{ok:true}`; solo quien lo creó (`403` si no).

WebSocket `/ws?token=<token>`, mensajes JSON:

- Entrante `{tipo:"mensaje", sala_id, texto}` → se guarda y se difunde a los miembros conectados (incluido el autor, como eco): `{tipo:"mensaje", mensaje:{...}}`.
- Entrante `{tipo:"senal", sala_id, para, datos}` → reenvía `{tipo:"senal", de, de_nombre, sala_id, datos}` al usuario destino si está conectado (ambos deben ser miembros de la sala). `datos` es libre: `{clase:"invitacion"|"aceptar"|"rechazar"|"colgar"|"offer"|"answer"|"ice", ...}`.
- Entrante `{tipo:"entrar_sala", sala_id}` → difunde `{tipo:"presencia", sala_id, usuarios:[{id,nombre}]}` con los miembros conectados. La presencia también se redifunde cuando alguien se desconecta.
- Saliente `{tipo:"evento", evento}` al crear un evento.
- Saliente `{tipo:"recordatorio", evento}` cuando un evento empieza en ≤15 minutos (revisión cada 60 s).
- Saliente `{tipo:"error", error}` solo al autor cuando un mensaje WS es inválido (p. ej. destino de `senal` no conectado).

## Notas de diseño

- Todo el SQL vive en `src/db.rs` (funciones por entidad que reciben la
  conexión); los handlers no escriben SQL. Es la costura para migrar a
  Postgres: el comentario al inicio de `db.rs` detalla qué cambiaría
  (sqlx + pool async, placeholders `$1`, `RETURNING id`, tipos).
- Ojo en Render: el disco es efímero, así que el archivo SQLite y
  `uploads/` se pierden en cada despliegue/reinicio. Para datos que
  sobrevivan hace falta Postgres (Render lo ofrece) y almacenamiento
  externo para los archivos.
- Una sola conexión SQLite tras un `Mutex`: suficiente para el prototipo y
  sin bloqueos durante `.await`.
- Las sesiones no caducan y no hay endpoint de logout (prototipo).
- CORS permisivo para desarrollo.
