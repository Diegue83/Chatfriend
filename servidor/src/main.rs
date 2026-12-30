//! Servidor de mensajería (prototipo).
//!
//! - REST con axum 0.8 + SQLite (rusqlite, bundled) tras la capa `db`.
//! - Autenticación con token aleatorio guardado en la tabla `sesiones`
//!   (header `Authorization: Bearer <token>`; en WebSocket, `?token=`).
//! - WebSocket para mensajes de sala, señalización WebRTC (`senal`),
//!   presencia y recordatorios de eventos.
//! - Subida de fotos/videos por multipart, servidos desde `/archivos/`.
//!
//! Variables de entorno:
//! - `PORT`           puerto de escucha en 0.0.0.0 (defecto: 8080).
//!                    Render inyecta `PORT`; hay que leerlo de ahí.
//! - `DATABASE_PATH`  ruta del archivo SQLite (defecto: `mensajeria.db`)
//! - `UPLOADS_DIR`    carpeta de archivos subidos (defecto: `uploads`)
//!
//! Nota de despliegue: en Render el disco es efímero, así que SQLite y
//! `uploads/` se pierden en cada despliegue/reinicio. La capa de datos
//! está encapsulada en `db.rs` para migrar a Postgres sin tocar los
//! handlers (ver el comentario al inicio de ese módulo); los archivos
//! necesitarían almacenamiento externo (S3 o similar).

mod db;

use std::{
    collections::HashMap,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, FromRequestParts, Multipart, Path, Query, State,
    },
    http::{header, request::Parts, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use db::{Evento, Mensaje, Sala, Usuario};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{io::AsyncWriteExt, sync::mpsc};
use tower_http::cors::CorsLayer;

/// Límite de tamaño para archivos subidos: 50 MB.
const LIMITE_ARCHIVO: u64 = 50 * 1024 * 1024;
/// Margen sobre el límite para el resto del cuerpo multipart.
const LIMITE_CUERPO: usize = 51 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Estado compartido
// ---------------------------------------------------------------------------

/// Canal hacia una conexión WebSocket concreta: (id de conexión, emisor).
type Conexion = (u64, mpsc::UnboundedSender<Message>);

#[derive(Clone)]
struct AppState {
    /// Conexión SQLite única tras un Mutex. Las operaciones son cortas y
    /// nunca se mantiene el bloqueo durante un `.await`, así que basta
    /// para un prototipo. Con Postgres esto sería un pool (ver `db.rs`).
    db: Arc<Mutex<Connection>>,
    uploads_dir: PathBuf,
    /// Usuarios conectados por WebSocket: usuario_id -> conexiones abiertas
    /// (un usuario puede tener varias pestañas/dispositivos a la vez).
    clientes: Arc<Mutex<HashMap<i64, Vec<Conexion>>>>,
}

impl AppState {
    fn db(&self) -> MutexGuard<'_, Connection> {
        // Si un hilo entró en pánico con el bloqueo tomado, seguimos usando
        // la conexión en vez de tumbar todo el servidor.
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clientes(&self) -> MutexGuard<'_, HashMap<i64, Vec<Conexion>>> {
        self.clientes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Envía un texto JSON a todas las conexiones de un usuario.
    /// Devuelve `true` si al menos una conexión lo recibió.
    fn enviar_a_usuario(&self, usuario_id: i64, texto: &str) -> bool {
        let mut entregado = false;
        let mut clientes = self.clientes();
        let quedo_vacio = match clientes.get_mut(&usuario_id) {
            Some(conexiones) => {
                conexiones.retain(|(_, tx)| {
                    let ok = tx.send(Message::Text(texto.to_owned().into())).is_ok();
                    entregado = entregado || ok;
                    ok
                });
                conexiones.is_empty()
            }
            None => false,
        };
        if quedo_vacio {
            clientes.remove(&usuario_id);
        }
        entregado
    }

    /// Difunde un texto JSON a todos los miembros conectados de una sala
    /// (incluido quien originó el evento; el cliente lo usa como eco).
    fn difundir_a_sala(&self, sala_id: i64, texto: &str) {
        let miembros: Vec<i64> = {
            let db = self.db();
            db::miembros_ids(&db, sala_id).unwrap_or_default()
        };
        for usuario_id in miembros {
            self.enviar_a_usuario(usuario_id, texto);
        }
    }

    /// Construye y difunde el mensaje de presencia de una sala:
    /// `{tipo:"presencia", sala_id, usuarios:[{id,nombre}]}` con los
    /// miembros que tienen al menos una conexión WebSocket abierta.
    fn difundir_presencia(&self, sala_id: i64) {
        let miembros: Vec<Usuario> = {
            let db = self.db();
            match db::miembros(&db, sala_id) {
                Ok(miembros) => miembros,
                Err(_) => return,
            }
        };

        let conectados: Vec<Usuario> = {
            let clientes = self.clientes();
            miembros
                .into_iter()
                .filter(|u| clientes.get(&u.id).map_or(false, |c| !c.is_empty()))
                .collect()
        };

        let payload = json!({
            "tipo": "presencia",
            "sala_id": sala_id,
            "usuarios": conectados,
        })
        .to_string();
        self.difundir_a_sala(sala_id, &payload);
    }
}

// ---------------------------------------------------------------------------
// Errores: siempre JSON {error: "..."}
// ---------------------------------------------------------------------------

struct ApiError(StatusCode, String);

impl ApiError {
    fn new(status: StatusCode, mensaje: impl Into<String>) -> Self {
        ApiError(status, mensaje.into())
    }
    fn bad_request(mensaje: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, mensaje)
    }
    fn unauthorized(mensaje: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, mensaje)
    }
    fn forbidden(mensaje: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, mensaje)
    }
    fn not_found(mensaje: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, mensaje)
    }
    fn conflict(mensaje: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, mensaje)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<db::DbError> for ApiError {
    fn from(e: db::DbError) -> Self {
        eprintln!("error de base de datos: {e}");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "error interno de base de datos",
        )
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ---------------------------------------------------------------------------
// Tipos de entrada/salida propios de la API (las entidades viven en db.rs)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct AuthRespuesta {
    token: String,
    usuario: Usuario,
}

#[derive(Deserialize)]
struct Credenciales {
    nombre: String,
    clave: String,
}

#[derive(Deserialize)]
struct CrearSala {
    nombre: String,
}

#[derive(Deserialize)]
struct UnirseSala {
    codigo: String,
}

#[derive(Deserialize)]
struct CrearEvento {
    titulo: String,
    #[serde(default)]
    descripcion: String,
    fecha_hora: String,
}

#[derive(Deserialize)]
struct WsQuery {
    token: Option<String>,
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

/// Token de sesión: 32 bytes aleatorios en hexadecimal (64 caracteres).
fn generar_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Código de invitación de 6 caracteres, sin caracteres ambiguos (0/O, 1/I/L).
fn generar_codigo() -> String {
    const ALFABETO: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..6)
        .map(|_| ALFABETO[rng.gen_range(0..ALFABETO.len())] as char)
        .collect()
}

/// Acepta RFC 3339 (`2026-12-31T20:00:00-06:00` o con `Z`) y, como
/// respaldo, fecha-hora sin zona (`2026-12-31T20:00[:00]`), que se
/// interpreta como UTC.
fn parsear_fecha(texto: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(texto) {
        return Some(dt.with_timezone(&Utc));
    }
    for formato in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(texto, formato) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

fn validar_nombre(nombre: &str) -> ApiResult<String> {
    let nombre = nombre.trim().to_owned();
    if nombre.is_empty() {
        return Err(ApiError::bad_request("el nombre no puede estar vacío"));
    }
    if nombre.chars().count() > 50 {
        return Err(ApiError::bad_request("el nombre es demasiado largo"));
    }
    Ok(nombre)
}

/// Comprueba que la sala existe y que el usuario es miembro.
fn exigir_miembro(db: &Connection, sala_id: i64, usuario_id: i64) -> ApiResult<()> {
    if !db::sala_existe(db, sala_id)? {
        return Err(ApiError::not_found("la sala no existe"));
    }
    if !db::es_miembro(db, sala_id, usuario_id)? {
        return Err(ApiError::forbidden("no eres miembro de esta sala"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Autenticación (extractor)
// ---------------------------------------------------------------------------

/// Usuario autenticado vía `Authorization: Bearer <token>`.
struct AuthUser(Usuario);

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|valor| valor.to_str().ok())
            .and_then(|valor| valor.strip_prefix("Bearer "))
            .map(|token| token.trim())
            .filter(|token| !token.is_empty())
            .ok_or_else(|| ApiError::unauthorized("falta el token de sesión"))?;

        let db = state.db();
        match db::usuario_por_token(&db, token)? {
            Some(usuario) => Ok(AuthUser(usuario)),
            None => Err(ApiError::unauthorized("token inválido")),
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers REST
// ---------------------------------------------------------------------------

async fn salud() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn registro(
    State(state): State<AppState>,
    Json(entrada): Json<Credenciales>,
) -> ApiResult<(StatusCode, Json<AuthRespuesta>)> {
    let nombre = validar_nombre(&entrada.nombre)?;
    if entrada.clave.chars().count() < 4 {
        return Err(ApiError::bad_request(
            "la clave debe tener al menos 4 caracteres",
        ));
    }

    // Hash fuera del bloqueo de la base de datos (argon2 es lento a propósito).
    let sal = SaltString::generate(&mut OsRng);
    let clave_hash = Argon2::default()
        .hash_password(entrada.clave.as_bytes(), &sal)
        .map_err(|e| {
            eprintln!("error al hashear la clave: {e}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "error interno")
        })?
        .to_string();

    let db = state.db();
    if db::nombre_en_uso(&db, &nombre)? {
        return Err(ApiError::conflict("ese nombre ya está registrado"));
    }
    let usuario = db::crear_usuario(&db, &nombre, &clave_hash)?;
    let token = generar_token();
    db::crear_sesion(&db, usuario.id, &token)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthRespuesta { token, usuario }),
    ))
}

async fn login(
    State(state): State<AppState>,
    Json(entrada): Json<Credenciales>,
) -> ApiResult<Json<AuthRespuesta>> {
    let credenciales = {
        let db = state.db();
        db::buscar_credenciales(&db, entrada.nombre.trim())?
    };

    // Mismo error si el usuario no existe o si la clave no coincide.
    let (usuario, clave_hash) =
        credenciales.ok_or_else(|| ApiError::unauthorized("nombre o clave incorrectos"))?;
    let hash_guardado = PasswordHash::new(&clave_hash)
        .map_err(|_| ApiError::unauthorized("nombre o clave incorrectos"))?;
    Argon2::default()
        .verify_password(entrada.clave.as_bytes(), &hash_guardado)
        .map_err(|_| ApiError::unauthorized("nombre o clave incorrectos"))?;

    let token = generar_token();
    {
        let db = state.db();
        db::crear_sesion(&db, usuario.id, &token)?;
    }
    Ok(Json(AuthRespuesta { token, usuario }))
}

async fn crear_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<CrearSala>,
) -> ApiResult<Json<Sala>> {
    let nombre = validar_nombre(&entrada.nombre)?;
    let db = state.db();

    // Código único de 6 caracteres; reintenta si choca con uno existente.
    let mut codigo = generar_codigo();
    for _ in 0..20 {
        if !db::codigo_en_uso(&db, &codigo)? {
            break;
        }
        codigo = generar_codigo();
    }

    let sala = db::crear_sala(&db, &nombre, &codigo, usuario.id)?;
    Ok(Json(sala))
}

async fn unirse_a_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<UnirseSala>,
) -> ApiResult<Json<Sala>> {
    let codigo = entrada.codigo.trim().to_uppercase();
    let db = state.db();

    let sala = db::sala_por_codigo(&db, &codigo)?
        .ok_or_else(|| ApiError::not_found("no hay ninguna sala con ese código"))?;
    // Unirse dos veces no es error: simplemente ya eres miembro.
    db::agregar_miembro(&db, sala.id, usuario.id)?;
    Ok(Json(sala))
}

async fn listar_salas(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
) -> ApiResult<Json<Vec<Sala>>> {
    let db = state.db();
    Ok(Json(db::salas_de_usuario(&db, usuario.id)?))
}

async fn historial_mensajes(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Vec<Mensaje>>> {
    let db = state.db();
    exigir_miembro(&db, sala_id, usuario.id)?;
    Ok(Json(db::mensajes_de_sala(&db, sala_id)?))
}

// --- Archivos ---------------------------------------------------------------

/// Determina ("foto"|"video", extensión a guardar) a partir del nombre del
/// archivo y su content-type. Devuelve `None` si no es imagen ni video.
fn clasificar_archivo(
    nombre_archivo: Option<&str>,
    content_type: Option<&str>,
) -> Option<(&'static str, String)> {
    const EXT_FOTO: [&str; 5] = ["jpg", "jpeg", "png", "gif", "webp"];
    const EXT_VIDEO: [&str; 3] = ["mp4", "webm", "mov"];

    let extension = nombre_archivo
        .and_then(|nombre| FsPath::new(nombre).extension())
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase());

    let tipo_por_extension = extension.as_deref().and_then(|ext| {
        if EXT_FOTO.contains(&ext) {
            Some("foto")
        } else if EXT_VIDEO.contains(&ext) {
            Some("video")
        } else {
            None
        }
    });

    let content_type = content_type
        .map(|ct| ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
    let tipo_por_contenido = content_type.as_deref().and_then(|ct| {
        if ct.starts_with("image/") {
            Some("foto")
        } else if ct.starts_with("video/") {
            Some("video")
        } else {
            None
        }
    });

    // Si el content-type declara algo que no es imagen/video (y no es el
    // genérico octet-stream), se rechaza aunque la extensión parezca válida.
    if let Some(ct) = content_type.as_deref() {
        if tipo_por_contenido.is_none() && ct != "application/octet-stream" && !ct.is_empty() {
            return None;
        }
    }
    // Extensión y content-type deben coincidir en la clase de archivo.
    if let (Some(a), Some(b)) = (tipo_por_extension, tipo_por_contenido) {
        if a != b {
            return None;
        }
    }

    match (tipo_por_extension, extension) {
        (Some(tipo), Some(ext)) => Some((tipo, ext)),
        // Sin extensión útil: se deduce del content-type.
        (None, _) => {
            let tipo = tipo_por_contenido?;
            let subtipo = content_type.as_deref()?.split('/').nth(1)?;
            let ext = match subtipo {
                "jpeg" => "jpg",
                "quicktime" => "mov",
                otro if EXT_FOTO.contains(&otro) || EXT_VIDEO.contains(&otro) => otro,
                _ => return None,
            };
            Some((tipo, ext.to_owned()))
        }
        _ => None,
    }
}

async fn subir_archivo(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    mut multipart: Multipart,
) -> ApiResult<Json<Mensaje>> {
    {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
    }

    // Busca el campo "archivo" y lo escribe en disco por trozos,
    // contando bytes para imponer el límite de 50 MB.
    let mut guardado: Option<(String, &'static str)> = None; // (nombre en disco, tipo)
    while let Some(mut campo) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("multipart inválido: {e}")))?
    {
        if campo.name() != Some("archivo") {
            continue;
        }
        let (tipo, extension) =
            clasificar_archivo(campo.file_name(), campo.content_type()).ok_or_else(|| {
                ApiError::bad_request("solo se permiten imágenes (jpg, png, gif, webp) y videos (mp4, webm, mov)")
            })?;

        let mut aleatorio = [0u8; 8];
        rand::thread_rng().fill(&mut aleatorio);
        let sufijo: String = aleatorio.iter().map(|b| format!("{b:02x}")).collect();
        let nombre_disco = format!(
            "{}-{}.{}",
            Utc::now().timestamp_millis(),
            sufijo,
            extension
        );
        let ruta = state.uploads_dir.join(&nombre_disco);

        let mut archivo = tokio::fs::File::create(&ruta).await.map_err(|e| {
            eprintln!("no se pudo crear {}: {e}", ruta.display());
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no se pudo guardar el archivo")
        })?;

        let mut total: u64 = 0;
        let mut resultado: ApiResult<()> = Ok(());
        loop {
            match campo.chunk().await {
                Ok(Some(trozo)) => {
                    total += trozo.len() as u64;
                    if total > LIMITE_ARCHIVO {
                        resultado = Err(ApiError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "el archivo supera el límite de 50 MB",
                        ));
                        break;
                    }
                    if let Err(e) = archivo.write_all(&trozo).await {
                        eprintln!("error escribiendo {}: {e}", ruta.display());
                        resultado = Err(ApiError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "no se pudo guardar el archivo",
                        ));
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    resultado = Err(ApiError::bad_request(format!("multipart inválido: {e}")));
                    break;
                }
            }
        }
        drop(archivo);

        if let Err(error) = resultado {
            let _ = tokio::fs::remove_file(&ruta).await;
            return Err(error);
        }
        if total == 0 {
            let _ = tokio::fs::remove_file(&ruta).await;
            return Err(ApiError::bad_request("el archivo está vacío"));
        }

        guardado = Some((nombre_disco, tipo));
        break;
    }

    let (nombre_disco, tipo) =
        guardado.ok_or_else(|| ApiError::bad_request("falta el campo \"archivo\""))?;
    let archivo_url = format!("/archivos/{nombre_disco}");

    let mensaje = {
        let db = state.db();
        match db::insertar_mensaje(&db, sala_id, usuario.id, "", Some(&archivo_url), Some(tipo)) {
            Ok(mensaje) => mensaje,
            Err(error) => {
                // No dejar archivos huérfanos si falla el registro.
                let ruta = state.uploads_dir.join(&nombre_disco);
                tokio::spawn(async move {
                    let _ = tokio::fs::remove_file(ruta).await;
                });
                return Err(error.into());
            }
        }
    };

    let payload = json!({ "tipo": "mensaje", "mensaje": mensaje }).to_string();
    state.difundir_a_sala(sala_id, &payload);
    Ok(Json(mensaje))
}

/// Sirve un archivo subido. Sin autenticación a propósito: las etiquetas
/// `<img>`/`<video>` del navegador no pueden mandar el header Bearer.
/// Los nombres en disco son aleatorios, así que la URL actúa como secreto.
async fn servir_archivo(
    State(state): State<AppState>,
    Path(nombre): Path<String>,
) -> ApiResult<Response> {
    // Protección contra path traversal: solo un nombre simple, sin
    // separadores ni "..", con caracteres seguros.
    let nombre_seguro = !nombre.is_empty()
        && !nombre.contains('/')
        && !nombre.contains('\\')
        && !nombre.contains("..")
        && nombre
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !nombre_seguro {
        return Err(ApiError::bad_request("nombre de archivo inválido"));
    }

    let ruta = state.uploads_dir.join(&nombre);
    // Segunda barrera: la ruta real debe quedar dentro de uploads/.
    let base = tokio::fs::canonicalize(&state.uploads_dir)
        .await
        .map_err(|_| ApiError::not_found("el archivo no existe"))?;
    let ruta_real = tokio::fs::canonicalize(&ruta)
        .await
        .map_err(|_| ApiError::not_found("el archivo no existe"))?;
    if !ruta_real.starts_with(&base) || !ruta_real.is_file() {
        return Err(ApiError::not_found("el archivo no existe"));
    }

    let contenido = tokio::fs::read(&ruta_real)
        .await
        .map_err(|_| ApiError::not_found("el archivo no existe"))?;

    let extension = FsPath::new(&nombre)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default();
    let content_type = match extension.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        _ => "application/octet-stream",
    };

    Ok((
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "private, max-age=86400"),
        ],
        contenido,
    )
        .into_response())
}

// --- Eventos ----------------------------------------------------------------

async fn listar_eventos(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Vec<Evento>>> {
    let db = state.db();
    exigir_miembro(&db, sala_id, usuario.id)?;
    Ok(Json(db::eventos_de_sala(&db, sala_id)?))
}

async fn crear_evento(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    Json(entrada): Json<CrearEvento>,
) -> ApiResult<Json<Evento>> {
    let titulo = entrada.titulo.trim().to_owned();
    if titulo.is_empty() {
        return Err(ApiError::bad_request("el título no puede estar vacío"));
    }
    if parsear_fecha(&entrada.fecha_hora).is_none() {
        return Err(ApiError::bad_request(
            "fecha_hora debe ser ISO 8601, p. ej. 2026-12-31T20:00:00-06:00",
        ));
    }

    let evento = {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
        db::insertar_evento(
            &db,
            sala_id,
            &titulo,
            entrada.descripcion.trim(),
            &entrada.fecha_hora,
            usuario.id,
        )?
    };

    let payload = json!({ "tipo": "evento", "evento": evento }).to_string();
    state.difundir_a_sala(sala_id, &payload);
    Ok(Json(evento))
}

/// Solo quien creó el evento puede borrarlo.
async fn borrar_evento(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(evento_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let evento = db::obtener_evento(&db, evento_id)?
        .ok_or_else(|| ApiError::not_found("el evento no existe"))?;
    if evento.creado_por != usuario.id {
        return Err(ApiError::forbidden(
            "solo quien creó el evento puede borrarlo",
        ));
    }
    db::borrar_evento(&db, evento_id)?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

async fn ws_handler(
    State(state): State<AppState>,
    Query(query): Query<WsQuery>,
    upgrade: WebSocketUpgrade,
) -> Response {
    // El navegador no puede mandar headers en el handshake WebSocket,
    // así que el token viaja en la query: /ws?token=<token>
    let usuario = query.token.as_deref().and_then(|token| {
        let db = state.db();
        db::usuario_por_token(&db, token).ok().flatten()
    });
    match usuario {
        Some(usuario) => upgrade.on_upgrade(move |socket| manejar_socket(socket, state, usuario)),
        None => ApiError::unauthorized("token inválido").into_response(),
    }
}

async fn manejar_socket(socket: WebSocket, state: AppState, usuario: Usuario) {
    let (mut emisor_ws, mut receptor_ws) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let conexion_id: u64 = rand::thread_rng().gen();

    state
        .clientes()
        .entry(usuario.id)
        .or_default()
        .push((conexion_id, tx.clone()));

    // Tarea que vuelca el canal interno al socket.
    let tarea_envio = tokio::spawn(async move {
        while let Some(mensaje) = rx.recv().await {
            if emisor_ws.send(mensaje).await.is_err() {
                break;
            }
        }
    });

    while let Some(resultado) = receptor_ws.next().await {
        match resultado {
            Ok(Message::Text(texto)) => {
                procesar_mensaje_ws(&state, &usuario, texto.as_str());
            }
            Ok(Message::Ping(datos)) => {
                let _ = tx.send(Message::Pong(datos));
            }
            Ok(Message::Close(_)) | Err(_) => break,
            _ => {} // Binary y Pong se ignoran.
        }
    }

    // Desconexión: quitar esta conexión del registro.
    {
        let mut clientes = state.clientes();
        if let Some(conexiones) = clientes.get_mut(&usuario.id) {
            conexiones.retain(|(id, _)| *id != conexion_id);
            if conexiones.is_empty() {
                clientes.remove(&usuario.id);
            }
        }
    }
    drop(tx);
    tarea_envio.abort();

    // Avisar la nueva presencia en las salas del usuario.
    let salas: Vec<Sala> = {
        let db = state.db();
        db::salas_de_usuario(&db, usuario.id).unwrap_or_default()
    };
    for sala in salas {
        state.difundir_presencia(sala.id);
    }
}

/// Envía `{tipo:"error", error:"..."}` solo a quien originó el problema.
fn enviar_error_ws(state: &AppState, usuario_id: i64, mensaje: &str) {
    let payload = json!({ "tipo": "error", "error": mensaje }).to_string();
    state.enviar_a_usuario(usuario_id, &payload);
}

fn procesar_mensaje_ws(state: &AppState, usuario: &Usuario, texto: &str) {
    let valor: Value = match serde_json::from_str(texto) {
        Ok(valor) => valor,
        Err(_) => {
            enviar_error_ws(state, usuario.id, "mensaje JSON inválido");
            return;
        }
    };

    match valor.get("tipo").and_then(Value::as_str) {
        // {tipo:"mensaje", sala_id, texto}
        Some("mensaje") => {
            let sala_id = valor.get("sala_id").and_then(Value::as_i64);
            let texto_mensaje = valor
                .get("texto")
                .and_then(Value::as_str)
                .map(|t| t.trim().to_owned());
            let (sala_id, texto_mensaje) = match (sala_id, texto_mensaje) {
                (Some(sala_id), Some(texto)) if !texto.is_empty() => (sala_id, texto),
                _ => {
                    enviar_error_ws(state, usuario.id, "faltan sala_id o texto");
                    return;
                }
            };
            if texto_mensaje.chars().count() > 4000 {
                enviar_error_ws(state, usuario.id, "el mensaje es demasiado largo");
                return;
            }

            let mensaje = {
                let db = state.db();
                if let Err(error) = exigir_miembro(&db, sala_id, usuario.id) {
                    enviar_error_ws(state, usuario.id, &error.1);
                    return;
                }
                match db::insertar_mensaje(&db, sala_id, usuario.id, &texto_mensaje, None, None) {
                    Ok(mensaje) => mensaje,
                    Err(error) => {
                        eprintln!("error guardando mensaje: {error}");
                        enviar_error_ws(state, usuario.id, "no se pudo guardar el mensaje");
                        return;
                    }
                }
            };
            let payload = json!({ "tipo": "mensaje", "mensaje": mensaje }).to_string();
            state.difundir_a_sala(sala_id, &payload);
        }

        // {tipo:"senal", sala_id, para, datos} — señalización WebRTC e
        // invitaciones de llamada; `datos` es JSON libre del cliente
        // ({clase:"invitacion"|"aceptar"|"rechazar"|"colgar"|"offer"|"answer"|"ice", ...}).
        Some("senal") => {
            let sala_id = valor.get("sala_id").and_then(Value::as_i64);
            let para = valor.get("para").and_then(Value::as_i64);
            let datos = valor.get("datos").cloned().unwrap_or(Value::Null);
            let (sala_id, para) = match (sala_id, para) {
                (Some(sala_id), Some(para)) => (sala_id, para),
                _ => {
                    enviar_error_ws(state, usuario.id, "faltan sala_id o para");
                    return;
                }
            };

            {
                let db = state.db();
                // Ambos deben ser miembros de la sala indicada.
                let ambos_miembros = exigir_miembro(&db, sala_id, usuario.id).is_ok()
                    && db::es_miembro(&db, sala_id, para).unwrap_or(false);
                if !ambos_miembros {
                    enviar_error_ws(
                        state,
                        usuario.id,
                        "ambos usuarios deben ser miembros de la sala",
                    );
                    return;
                }
            }

            let payload = json!({
                "tipo": "senal",
                "de": usuario.id,
                "de_nombre": usuario.nombre,
                "sala_id": sala_id,
                "datos": datos,
            })
            .to_string();
            if !state.enviar_a_usuario(para, &payload) {
                enviar_error_ws(state, usuario.id, "el usuario destino no está conectado");
            }
        }

        // {tipo:"entrar_sala", sala_id}
        Some("entrar_sala") => {
            let sala_id = match valor.get("sala_id").and_then(Value::as_i64) {
                Some(sala_id) => sala_id,
                None => {
                    enviar_error_ws(state, usuario.id, "falta sala_id");
                    return;
                }
            };
            {
                let db = state.db();
                if let Err(error) = exigir_miembro(&db, sala_id, usuario.id) {
                    enviar_error_ws(state, usuario.id, &error.1);
                    return;
                }
            }
            state.difundir_presencia(sala_id);
        }

        _ => enviar_error_ws(state, usuario.id, "tipo de mensaje no reconocido"),
    }
}

// ---------------------------------------------------------------------------
// Recordatorios de eventos
// ---------------------------------------------------------------------------

/// Cada 60 segundos busca eventos sin avisar que empiecen en los próximos
/// 15 minutos, los marca como avisados y difunde
/// `{tipo:"recordatorio", evento}` a los miembros conectados de la sala.
async fn tarea_recordatorios(state: AppState) {
    let mut intervalo = tokio::time::interval(Duration::from_secs(60));
    loop {
        intervalo.tick().await;

        let ahora = Utc::now();
        let limite = ahora + chrono::Duration::minutes(15);
        // Si el evento empezó hace más de 15 minutos sin avisar (servidor
        // apagado, por ejemplo), se marca avisado en silencio para no
        // revisarlo eternamente. Dentro de esa ventana sí se avisa tarde.
        let demasiado_tarde = ahora - chrono::Duration::minutes(15);

        let mut por_avisar: Vec<Evento> = Vec::new();
        {
            let db = state.db();
            let pendientes = match db::eventos_sin_avisar(&db) {
                Ok(eventos) => eventos,
                Err(e) => {
                    eprintln!("recordatorios: error consultando eventos: {e}");
                    continue;
                }
            };

            for evento in pendientes {
                let Some(fecha) = parsear_fecha(&evento.fecha_hora) else {
                    continue;
                };
                if fecha > limite {
                    continue; // Todavía no toca.
                }
                let _ = db::marcar_evento_avisado(&db, evento.id);
                if fecha >= demasiado_tarde {
                    por_avisar.push(evento);
                }
            }
        }

        for evento in por_avisar {
            let sala_id = evento.sala_id;
            let payload = json!({ "tipo": "recordatorio", "evento": evento }).to_string();
            state.difundir_a_sala(sala_id, &payload);
        }
    }
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Render (y la mayoría de PaaS) inyecta el puerto en PORT y exige
    // escuchar en 0.0.0.0, no en 127.0.0.1.
    let puerto: u16 = std::env::var("PORT")
        .ok()
        .and_then(|valor| valor.parse().ok())
        .unwrap_or(8080);
    let ruta_db = std::env::var("DATABASE_PATH").unwrap_or_else(|_| "mensajeria.db".to_owned());
    let uploads_dir =
        PathBuf::from(std::env::var("UPLOADS_DIR").unwrap_or_else(|_| "uploads".to_owned()));

    std::fs::create_dir_all(&uploads_dir)
        .unwrap_or_else(|e| panic!("no se pudo crear {}: {e}", uploads_dir.display()));

    let conexion = Connection::open(&ruta_db)
        .unwrap_or_else(|e| panic!("no se pudo abrir la base de datos {ruta_db}: {e}"));
    db::crear_esquema(&conexion).expect("no se pudo crear el esquema de la base de datos");

    let state = AppState {
        db: Arc::new(Mutex::new(conexion)),
        uploads_dir,
        clientes: Arc::new(Mutex::new(HashMap::new())),
    };

    tokio::spawn(tarea_recordatorios(state.clone()));

    let app = Router::new()
        .route("/api/salud", get(salud))
        .route("/api/registro", post(registro))
        .route("/api/login", post(login))
        .route("/api/salas", post(crear_sala).get(listar_salas))
        .route("/api/salas/unirse", post(unirse_a_sala))
        .route("/api/salas/{id}/mensajes", get(historial_mensajes))
        .route(
            "/api/salas/{id}/archivos",
            post(subir_archivo).layer(DefaultBodyLimit::max(LIMITE_CUERPO)),
        )
        .route(
            "/api/salas/{id}/eventos",
            get(listar_eventos).post(crear_evento),
        )
        .route("/api/eventos/{id}", delete(borrar_evento))
        .route("/archivos/{nombre}", get(servir_archivo))
        .route("/ws", get(ws_handler))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let direccion = format!("0.0.0.0:{puerto}");
    let listener = tokio::net::TcpListener::bind(&direccion)
        .await
        .unwrap_or_else(|e| panic!("no se pudo escuchar en {direccion}: {e}"));
    println!("servidor-mensajeria escuchando en http://{direccion}");
    axum::serve(listener, app)
        .await
        .expect("el servidor terminó con error");
}
