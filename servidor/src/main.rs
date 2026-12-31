//! Servidor de mensajería con E2EE y acceso limitado.
//!
//! - REST con axum 0.8 tras la capa `db`: Postgres (Neon) si hay
//!   `DATABASE_URL`, SQLite (rusqlite, bundled) si no.
//! - Autenticación con token aleatorio guardado en la tabla `sesiones`
//!   (header `Authorization: Bearer <token>`; en WebSocket, `?token=`).
//! - E2EE con fan-out: el cliente cifra una copia por destinatario y el
//!   servidor solo guarda/difunde `iv` + `ciphertext` opacos. Nunca ve
//!   texto plano de mensajes, archivos ni eventos, y no guarda ninguna
//!   clave privada (solo las claves públicas que publica cada usuario).
//! - Acceso limitado: registro con invitación de un solo uso del admin o
//!   pendiente de aprobación; ID público `CF-XXXXXX` para pedirse
//!   amistad; solo amigos aceptados pueden DM/llamarse/verse en línea;
//!   las salas solo entre usuarios aprobados. Todo se valida en cada
//!   endpoint y en cada mensaje WebSocket.
//! - Archivos: blob cifrado opaco (en `archivos.datos` BYTEA con
//!   Postgres; en disco con SQLite), descarga solo con Bearer y
//!   autorización por copia (no hay URLs públicas). El servidor no
//!   clasifica el blob: foto, vídeo, nota de voz, documento… todo es
//!   el mismo blob; mime/nombre/duración viajan en el plaintext.
//! - Mensajes efímeros: el envío acepta `expira_en` (ISO 8601) o
//!   `duracion_segundos` opcionales; el servidor guarda la expiración
//!   por mensaje, la difunde en `MensajeCifrado.expira_en`, borra
//!   copias y blob al vencer (al arrancar, cada 30 s y al servir
//!   historial) y avisa por WS con `{tipo:"mensaje_expirado",...}`.
//! - Privacidad entre usuarios: nadie ve a otros usuarios sin tener su
//!   código CF exacto. No hay directorio; las vistas de otros usuarios
//!   (miembros de sala, amigos, solicitudes, conversaciones, avisos WS)
//!   usan `UsuarioReducido`, sin `codigo_publico`, `estado` ni
//!   `es_admin`. El `Usuario` completo solo viaja para uno mismo y en
//!   el panel del admin. La presencia solo se revela entre amigos.
//! - Foto de perfil: JPEG reducido por el cliente, guardado en la BD
//!   SIN cifrar E2EE (a diferencia de los mensajes) y servido solo al
//!   propio usuario y a sus amigos aceptados.
//! - WebSocket para difusión personalizada (cada quien recibe SU copia),
//!   señalización WebRTC (`senal` solo entre amigos), presencia solo
//!   visible entre amigos y recordatorios de eventos.
//!
//! Variables de entorno:
//! - `PORT`           puerto de escucha en 0.0.0.0 (defecto: 8080).
//!                    Render inyecta `PORT`; hay que leerlo de ahí.
//! - `DATABASE_URL`   connection string de Postgres (Neon:
//!                    `postgres://...?sslmode=require`). Si está, todo
//!                    persiste ahí, blobs incluidos. Es el secreto de
//!                    runtime de Render; el de migraciones de GitHub
//!                    Actions es otro (`NEON_DATABASE_URL`, ver
//!                    `servidor/migraciones/README.md`).
//! - `DATABASE_PATH`  ruta del archivo SQLite si no hay
//!                    `DATABASE_URL` (defecto: `mensajeria.db`)
//! - `UPLOADS_DIR`    carpeta de archivos cifrados en modo SQLite
//!                    (defecto: `uploads`)
//! - `BORRAR_TRAS_ENTREGA` política futura de borrar mensajes del
//!                    servidor tras confirmar entrega (y expirar los
//!                    no entregados). PREPARADA PERO DESACTIVADA:
//!                    defecto `false` y, aunque se ponga `true`, el
//!                    servidor avisa por log y NO borra nada hasta
//!                    que Diego apruebe el cambio de historial que
//!                    implica (ver README de base de datos).
//! - `ADMIN_USUARIO`  opcional: nombre del admin sembrado desde el
//!                    entorno (solo junto a `ADMIN_CLAVE`). Nadie se
//!                    registra como admin desde la app.
//! - `ADMIN_CLAVE`    opcional, junto a `ADMIN_USUARIO`: contraseña de
//!                    ese admin. En cada arranque la cuenta se crea si
//!                    no existe o se actualiza (clave incluida) si ya
//!                    existe: así el admin persiste aunque el disco de
//!                    Render se borre, sin registrarlo a mano. La clave
//!                    nunca va en el repo, solo en el entorno.
//! - `ICE_SERVERS_JSON` opcional: array JSON de `iceServers` WebRTC
//!                    que devuelve `GET /api/ice` (STUN/TURN propios).
//!                    Sin ponerla: STUN de Google + TURN público de
//!                    OpenRelay (solo para pruebas).
//!
//! Nota de despliegue: en Render el disco es efímero. Con
//! `DATABASE_URL` (Neon) cuentas, historial, eventos y blobs viven en
//! Postgres y sobreviven a reinicios/redeploys; sin ella, SQLite +
//! `uploads/` se pierden como hasta v0.5.0. Ojo al límite de
//! almacenamiento del plan gratuito de Neon (~0.5 GB): los blobs
//! cuentan, y cada archivo puede pesar hasta 50 MB.
//!
//! Contrato completo de la API/WS y modelo de seguridad: ver
//! `servidor/README.md`.

mod db;

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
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
use chrono::{DateTime, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use db::{CopiaEntrada, EventoCifrado, MensajeCifrado, Sala, SolicitudConUsuario, Usuario};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use db::Conexion as ConexionDb;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{io::AsyncWriteExt, sync::mpsc};
use tower_http::cors::CorsLayer;

/// Límite de tamaño para el blob cifrado subido: 50 MB.
const LIMITE_ARCHIVO: u64 = 50 * 1024 * 1024;
/// Margen sobre el límite para el resto del cuerpo multipart (incluido el
/// campo `copias`, que con muchos miembros puede pesar).
const LIMITE_CUERPO_MULTIPART: usize = 56 * 1024 * 1024;
/// Límite de cuerpo para los POST JSON con `copias` (mensajes/eventos).
/// El defecto de axum (2 MB) se quedaría corto con salas grandes.
const LIMITE_CUERPO_COPIAS: usize = 8 * 1024 * 1024;
/// Máximo de copias por mensaje/evento (= máximo de destinatarios).
const MAX_COPIAS: usize = 500;
/// `iv` en base64: 12 bytes son 16 caracteres; se da margen de sobra.
const MAX_IV: usize = 128;
/// `ciphertext` en base64 por copia. Un texto largo o la clave+metadatos
/// de un archivo caben de sobra; esto solo frena abusos.
const MAX_CIPHERTEXT: usize = 64 * 1024;
/// Campo `copias` del multipart de archivos (string JSON).
const MAX_COPIAS_JSON: usize = 4 * 1024 * 1024;
/// Clave pública JWK como string: ~2 KB máximo.
const MAX_CLAVE_PUBLICA: usize = 2048;
/// Duración máxima de un mensaje efímero: 365 días. Más allá ya no es
/// efímero, es historial con fecha de borrado lejana; el mínimo es 1 s.
const MAX_DURACION_EFIMERO_SEGUNDOS: i64 = 365 * 24 * 60 * 60;

// ---------------------------------------------------------------------------
// Estado compartido
// ---------------------------------------------------------------------------

/// Canal hacia una conexión WebSocket concreta: (id de conexión, emisor).
type Conexion = (u64, mpsc::UnboundedSender<Message>);

#[derive(Clone)]
struct AppState {
    /// Conexión única tras un Mutex (Postgres de Neon si hay
    /// `DATABASE_URL`; SQLite si no). Las operaciones son cortas y
    /// nunca se mantiene el bloqueo durante un `.await`, así que a
    /// esta escala basta una conexión sin pool (ver `db.rs`).
    db: Arc<Mutex<ConexionDb>>,
    uploads_dir: PathBuf,
    /// true con Postgres: el blob cifrado se guarda en
    /// `archivos.datos` (BYTEA) y persiste; false con SQLite: va a
    /// disco en `uploads_dir`, como hasta v0.5.0.
    blobs_en_bd: bool,
    /// Usuarios conectados por WebSocket: usuario_id -> conexiones abiertas
    /// (un usuario puede tener varias pestañas/dispositivos a la vez).
    clientes: Arc<Mutex<HashMap<i64, Vec<Conexion>>>>,
    /// Nombre del admin según `ADMIN_USUARIO` (si la variable está puesta).
    admin_usuario: Option<String>,
    /// true si el admin se sembró desde el entorno (ADMIN_USUARIO +
    /// ADMIN_CLAVE): esa cuenta no se puede desactivar/rechazar y
    /// nadie puede registrarse como admin desde la app.
    admin_sembrado: bool,
}

impl AppState {
    fn db(&self) -> MutexGuard<'_, ConexionDb> {
        // Si un hilo entró en pánico con el bloqueo tomado, seguimos usando
        // la conexión en vez de tumbar todo el servidor.
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clientes(&self) -> MutexGuard<'_, HashMap<i64, Vec<Conexion>>> {
        self.clientes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn esta_en_linea(&self, usuario_id: i64) -> bool {
        self.clientes()
            .get(&usuario_id)
            .map_or(false, |conexiones| !conexiones.is_empty())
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

    /// Cierra las conexiones WebSocket de un usuario (al desactivarlo:
    /// borrar sus sesiones no basta si ya tiene un socket abierto).
    /// Al soltar los emisores, la tarea de envío de cada socket termina.
    fn desconectar_usuario(&self, usuario_id: i64) {
        self.clientes().remove(&usuario_id);
    }

    /// Difunde un mensaje cifrado: cada destinatario recibe SU copia
    /// (incluido el autor, como eco con la suya). En DM, `dm_con` se
    /// recalcula para el receptor: para el amigo, el "otro" es el autor.
    fn difundir_mensaje(&self, mensaje_autor: &MensajeCifrado, copias: &[CopiaEntrada]) {
        for copia in copias {
            let mut mensaje = mensaje_autor.clone();
            mensaje.iv = copia.iv.clone();
            mensaje.ciphertext = copia.ciphertext.clone();
            if mensaje.sala_id.is_none() && copia.destinatario_id != mensaje.autor_id {
                mensaje.dm_con = Some(mensaje.autor_id);
            }
            if copia.destinatario_id != mensaje.autor_id {
                // El estado solo lo ve el autor.
                mensaje.estado = None;
                mensaje.entregados = 0;
                mensaje.leidos = 0;
                mensaje.destinatarios = 0;
            }
            let payload = json!({ "tipo": "mensaje", "mensaje": mensaje }).to_string();
            let recibido = self.enviar_a_usuario(copia.destinatario_id, &payload);
            if recibido && copia.destinatario_id != mensaje_autor.autor_id {
                // Entregado por WS: se registra y se avisa al autor.
                let estado = {
                    let db = self.db();
                    db::marcar_entregado(&db, mensaje_autor.id, copia.destinatario_id)
                        .ok()
                        .flatten()
                };
                if let Some(estado) = estado {
                    self.notificar_estado(&estado);
                }
            }
        }
    }

    /// Avisa al autor el nuevo estado de su mensaje:
    /// `{tipo:"estado_mensaje", mensaje_id, estado, entregados, leidos,
    /// destinatarios}`. Solo el autor lo recibe.
    fn notificar_estado(&self, estado: &db::EstadoMensaje) {
        let payload = json!({
            "tipo": "estado_mensaje",
            "mensaje_id": estado.mensaje_id,
            "estado": estado.estado,
            "entregados": estado.entregados,
            "leidos": estado.leidos,
            "destinatarios": estado.destinatarios,
        })
        .to_string();
        self.enviar_a_usuario(estado.autor_id, &payload);
    }

    fn notificar_estados(&self, estados: &[db::EstadoMensaje]) {
        for estado in estados {
            self.notificar_estado(estado);
        }
    }

    /// Difunde un evento cifrado personalizado (`tipo` es "evento" al
    /// crearlo o "recordatorio" cuando toca avisar): cada destinatario
    /// recibe su copia, nadie recibe la de otro. En DM, `dm_con` se
    /// recalcula para el receptor igual que en los mensajes.
    fn difundir_evento(
        &self,
        tipo: &str,
        evento_creador: &EventoCifrado,
        copias: &[CopiaEntrada],
    ) {
        for copia in copias {
            let mut evento = evento_creador.clone();
            evento.iv = copia.iv.clone();
            evento.ciphertext = copia.ciphertext.clone();
            if evento.sala_id.is_none() && copia.destinatario_id != evento.creado_por {
                evento.dm_con = Some(evento.creado_por);
            }
            let payload = json!({ "tipo": tipo, "evento": evento }).to_string();
            self.enviar_a_usuario(copia.destinatario_id, &payload);
        }
    }

    /// Presencia de una sala, PERSONALIZADA por receptor: cada miembro
    /// recibe la lista de conectados que son sus amigos aceptados, más
    /// él mismo. Quien no es tu amigo no sabe si estás en línea, aunque
    /// compartáis sala.
    fn difundir_presencia(&self, sala_id: i64) {
        let (miembros, amigos_por_miembro): (Vec<Usuario>, HashMap<i64, HashSet<i64>>) = {
            let db = self.db();
            let miembros = match db::miembros(&db, sala_id) {
                Ok(miembros) => miembros,
                Err(_) => return,
            };
            let mut amigos = HashMap::new();
            for miembro in &miembros {
                let ids = db::ids_amigos(&db, miembro.id).unwrap_or_default();
                amigos.insert(miembro.id, ids.into_iter().collect::<HashSet<i64>>());
            }
            (miembros, amigos)
        };

        let conectados: HashSet<i64> = {
            let clientes = self.clientes();
            miembros
                .iter()
                .filter(|u| clientes.get(&u.id).map_or(false, |c| !c.is_empty()))
                .map(|u| u.id)
                .collect()
        };

        for receptor in &miembros {
            if !conectados.contains(&receptor.id) {
                continue;
            }
            let amigos = amigos_por_miembro.get(&receptor.id);
            let visibles: Vec<Value> = miembros
                .iter()
                .filter(|u| {
                    conectados.contains(&u.id)
                        && (u.id == receptor.id
                            || amigos.map_or(false, |a| a.contains(&u.id)))
                })
                .map(|u| json!({ "id": u.id, "nombre": u.nombre }))
                .collect();
            let payload = json!({
                "tipo": "presencia",
                "sala_id": sala_id,
                "usuarios": visibles,
            })
            .to_string();
            self.enviar_a_usuario(receptor.id, &payload);
        }
    }

    /// Avisa a los amigos aceptados de que un usuario se conectó o se
    /// desconectó: `{tipo:"presencia_amigos", usuario_id, en_linea}`.
    /// Solo los amigos reciben esto; nadie más sabe si estás en línea.
    fn difundir_presencia_amigos(&self, usuario_id: i64, en_linea: bool) {
        let amigos: Vec<i64> = {
            let db = self.db();
            db::ids_amigos(&db, usuario_id).unwrap_or_default()
        };
        let payload = json!({
            "tipo": "presencia_amigos",
            "usuario_id": usuario_id,
            "en_linea": en_linea,
        })
        .to_string();
        for amigo_id in amigos {
            self.enviar_a_usuario(amigo_id, &payload);
        }
    }

    /// Avisa a la otra parte de un cambio de amistad:
    /// `{tipo:"amistad", estado, usuario}`. El cliente suele re-pedir
    /// `GET /api/amigos` al recibirlo.
    fn notificar_amistad(&self, para_id: i64, de: &Usuario, estado: &str) {
        let payload = json!({
            "tipo": "amistad",
            "estado": estado,
            "usuario": UsuarioReducido::from(de),
        })
        .to_string();
        self.enviar_a_usuario(para_id, &payload);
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
struct RegistroEntrada {
    nombre: String,
    clave: String,
    #[serde(default)]
    codigo_invitacion: Option<String>,
}

#[derive(Deserialize)]
struct Credenciales {
    nombre: String,
    clave: String,
}

#[derive(Deserialize)]
struct ClavePublicaEntrada {
    clave_publica: String,
}

/// Vista de OTRO usuario sin datos que no debe ver quien lo recibe:
/// sin `codigo_publico` CF (nadie obtiene el ID de otro si esa persona
/// no se lo compartió), sin `estado` ni `es_admin`. Es lo que devuelven
/// miembros de sala, amigos, solicitudes y la notificación WS de
/// amistad. El `Usuario` completo solo viaja para uno mismo
/// (registro/login/`/api/yo`) y en el panel del admin.
#[derive(Serialize)]
struct UsuarioReducido {
    id: i64,
    nombre: String,
    clave_publica: Option<String>,
    tiene_foto: bool,
}

impl From<&Usuario> for UsuarioReducido {
    fn from(u: &Usuario) -> Self {
        UsuarioReducido {
            id: u.id,
            nombre: u.nombre.clone(),
            clave_publica: u.clave_publica.clone(),
            tiene_foto: u.tiene_foto,
        }
    }
}

/// Resultado de buscar por CF exacto: incluye el código porque quien
/// busca ya lo tecleó (la persona se lo compartió). Sin foto: aún no
/// son amigos, así que no puede verla.
#[derive(Serialize)]
struct UsuarioBuscado {
    id: i64,
    nombre: String,
    codigo_publico: String,
    clave_publica: Option<String>,
}

#[derive(Deserialize)]
struct FotoPerfilEntrada {
    /// JPEG en base64 (el cliente reduce a máx. 512px antes de subir).
    /// `null` o vacío = quitar la foto.
    #[serde(default)]
    foto_base64: Option<String>,
}

/// Solicitud de amistad con la vista reducida del otro usuario.
#[derive(Serialize)]
struct SolicitudRespuesta {
    solicitud_id: i64,
    usuario: UsuarioReducido,
}

#[derive(Serialize)]
struct InvitacionRespuesta {
    codigo: String,
}

#[derive(Deserialize)]
struct BuscarQuery {
    codigo: String,
}

#[derive(Serialize)]
struct BuscarRespuesta {
    usuario: UsuarioBuscado,
    /// "ninguna" | "amigos" | "enviada" | "recibida"
    relacion: String,
}

#[derive(Deserialize)]
struct SolicitarAmistadEntrada {
    codigo_publico: String,
}

#[derive(Serialize)]
struct SolicitarAmistadRespuesta {
    ok: bool,
    /// "pendiente" | "aceptada" (aceptada si el otro ya te había pedido)
    estado: String,
}

/// Vista reducida de un amigo + si está en línea (solo entre amigos).
#[derive(Serialize)]
struct AmigoConPresencia {
    #[serde(flatten)]
    usuario: UsuarioReducido,
    en_linea: bool,
}

#[derive(Serialize)]
struct AmigosRespuesta {
    amigos: Vec<AmigoConPresencia>,
    recibidas: Vec<SolicitudRespuesta>,
    enviadas: Vec<SolicitudRespuesta>,
}

#[derive(Deserialize)]
struct CrearSala {
    nombre: String,
}

#[derive(Deserialize)]
struct UnirseSala {
    codigo: String,
}

/// Cuerpo de los POST de mensajes cifrados: una copia por destinatario
/// y, opcionalmente, la expiración del mensaje efímero. Se manda SOLO
/// uno de los dos campos (o ninguno = no expira):
/// - `duracion_segundos`: segundos desde que el servidor acepta el
///   mensaje (recomendado: manda el reloj del servidor, no el del
///   cliente). Entero entre 1 y 31_536_000 (365 días).
/// - `expira_en`: instante ISO 8601 futuro, p. ej.
///   `2026-12-31T20:00:00Z` (con zona también vale; se normaliza a UTC).
#[derive(Deserialize)]
struct EnviarCopias {
    copias: Vec<CopiaEntrada>,
    #[serde(default)]
    expira_en: Option<String>,
    #[serde(default)]
    duracion_segundos: Option<i64>,
}

#[derive(Deserialize)]
struct CrearEvento {
    fecha_hora: String,
    copias: Vec<CopiaEntrada>,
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

/// Código de sala de 6 caracteres, sin caracteres ambiguos (0/O, 1/I/L).
fn generar_codigo_sala() -> String {
    db::generar_codigo_aleatorio(6)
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

/// Resuelve la expiración pedida al enviar un mensaje a su forma
/// guardada: instante UTC canónico con milisegundos
/// (`2026-12-31T20:00:00.000Z`), o `None` si el mensaje no expira.
/// Acepta `duracion_segundos` (desde ahora, reloj del servidor) o
/// `expira_en` (ISO 8601 futuro), pero no ambos: si el cliente manda
/// los dos, no hay forma de saber cuál manda. Rango válido: de 1
/// segundo a 365 días en el futuro.
fn resolver_expiracion(
    expira_en: Option<&str>,
    duracion_segundos: Option<i64>,
) -> ApiResult<Option<String>> {
    let ahora = Utc::now();
    let limite = ahora + chrono::Duration::seconds(MAX_DURACION_EFIMERO_SEGUNDOS);
    let fecha = match (expira_en, duracion_segundos) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "manda solo uno: expira_en o duracion_segundos",
            ));
        }
        (None, None) => return Ok(None),
        (None, Some(segundos)) => {
            if !(1..=MAX_DURACION_EFIMERO_SEGUNDOS).contains(&segundos) {
                return Err(ApiError::bad_request(format!(
                    "duracion_segundos debe estar entre 1 y {}",
                    MAX_DURACION_EFIMERO_SEGUNDOS
                )));
            }
            ahora + chrono::Duration::seconds(segundos)
        }
        (Some(texto), None) => {
            let fecha = parsear_fecha(texto.trim()).ok_or_else(|| {
                ApiError::bad_request(
                    "expira_en debe ser ISO 8601, p. ej. 2026-12-31T20:00:00Z",
                )
            })?;
            if fecha <= ahora {
                return Err(ApiError::bad_request(
                    "expira_en debe ser un instante futuro (o usa duracion_segundos)",
                ));
            }
            if fecha > limite {
                return Err(ApiError::bad_request(
                    "expira_en no puede estar a más de 365 días",
                ));
            }
            fecha
        }
    };
    Ok(Some(fecha.to_rfc3339_opts(SecondsFormat::Millis, true)))
}

/// ¿Es un nombre de blob seguro para unir a `uploads/`? Los generamos
/// nosotros (hex + `.bin`) y viven en la BD, pero ni al servir ni al
/// borrar un blob se confía en que la BD no fue tocada a mano.
fn es_nombre_disco_seguro(nombre: &str) -> bool {
    !nombre.is_empty()
        && !nombre.contains('/')
        && !nombre.contains('\\')
        && !nombre.contains("..")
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

/// Normaliza un código tecleado por el usuario (`CF-...`, `INV-...`,
/// código de sala): sin espacios y en mayúsculas.
fn normalizar_codigo(codigo: &str) -> String {
    codigo.trim().to_uppercase()
}

/// Comprueba que la sala existe y que el usuario es miembro.
fn exigir_miembro(db: &ConexionDb, sala_id: i64, usuario_id: i64) -> ApiResult<()> {
    if !db::sala_existe(db, sala_id)? {
        return Err(ApiError::not_found("la sala no existe"));
    }
    if !db::es_miembro(db, sala_id, usuario_id)? {
        return Err(ApiError::forbidden("no eres miembro de esta sala"));
    }
    Ok(())
}

/// Comprueba que dos usuarios son amigos aceptados (requisito para DM,
/// llamadas y presencia). Sin amistad no hay contacto directo.
fn exigir_amistad(db: &ConexionDb, usuario_id: i64, otro_id: i64) -> ApiResult<()> {
    // DM consigo mismo: no hace falta amistad con uno mismo.
    if usuario_id == otro_id {
        return Ok(());
    }
    if !db::son_amigos(db, usuario_id, otro_id)? {
        return Err(ApiError::forbidden(
            "solo puedes hacer esto con amigos aceptados",
        ));
    }
    Ok(())
}

/// Usuario destino de un DM: debe existir (404 si no) y, si
/// `exigir_aprobado`, estar aprobado (no se escribe a desactivados).
fn obtener_otro_usuario(
    db: &ConexionDb,
    otro_id: i64,
    exigir_aprobado: bool,
) -> ApiResult<Usuario> {
    let otro = db::usuario_por_id(db, otro_id)?
        .ok_or_else(|| ApiError::not_found("el usuario no existe"))?;
    if exigir_aprobado && otro.estado != "aprobado" {
        return Err(ApiError::forbidden("ese usuario no está disponible"));
    }
    Ok(otro)
}

/// `iv`/`ciphertext` deben ser base64 (estándar o url-safe) no vacío y
/// dentro del límite. El servidor no los descifra: solo frena basura.
fn validar_base64ish(valor: &str, maximo: usize, campo: &str) -> ApiResult<()> {
    if valor.is_empty() {
        return Err(ApiError::bad_request(format!("{campo} no puede estar vacío")));
    }
    if valor.len() > maximo {
        return Err(ApiError::bad_request(format!("{campo} es demasiado grande")));
    }
    let valido = valor
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='));
    if !valido {
        return Err(ApiError::bad_request(format!(
            "{campo} debe venir en base64"
        )));
    }
    Ok(())
}

/// Valida el fan-out: el conjunto de destinatarios de `copias` debe ser
/// EXACTAMENTE `esperados` (sin duplicados, sin extras, sin faltantes).
/// Así nadie puede colar una copia para un tercero ni dejar a un miembro
/// actual sin la suya. `mensaje_error` explica el conjunto esperado.
fn validar_copias(
    copias: &[CopiaEntrada],
    esperados: &[i64],
    mensaje_error: &str,
) -> ApiResult<()> {
    if copias.is_empty() || copias.len() > MAX_COPIAS {
        return Err(ApiError::bad_request("número de copias no válido"));
    }
    let destinatarios: HashSet<i64> = copias.iter().map(|c| c.destinatario_id).collect();
    let esperados_set: HashSet<i64> = esperados.iter().copied().collect();
    if destinatarios.len() != copias.len() || destinatarios != esperados_set {
        return Err(ApiError::bad_request(mensaje_error.to_owned()));
    }
    for copia in copias {
        validar_base64ish(&copia.iv, MAX_IV, "el iv de una copia")?;
        validar_base64ish(&copia.ciphertext, MAX_CIPHERTEXT, "el ciphertext de una copia")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Autenticación (extractores)
// ---------------------------------------------------------------------------

/// Resuelve el `Authorization: Bearer <token>` a un usuario y aplica la
/// regla de estado: por defecto solo "aprobado"; con `aceptar_pendiente`
/// también "pendiente" (para `GET /api/yo`). Rechazado/desactivado
/// siempre quedan fuera, aunque conserven un token viejo.
fn autenticar(
    parts: &Parts,
    state: &AppState,
    aceptar_pendiente: bool,
) -> ApiResult<Usuario> {
    let token = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|valor| valor.to_str().ok())
        .and_then(|valor| valor.strip_prefix("Bearer "))
        .map(|token| token.trim())
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::unauthorized("falta el token de sesión"))?;

    let usuario = {
        let db = state.db();
        db::usuario_por_token(&db, token)?
    }
    .ok_or_else(|| ApiError::unauthorized("token inválido"))?;

    match usuario.estado.as_str() {
        "aprobado" => Ok(usuario),
        "pendiente" if aceptar_pendiente => Ok(usuario),
        "pendiente" => Err(ApiError::forbidden(
            "tu cuenta está pendiente de aprobación",
        )),
        "rechazado" => Err(ApiError::forbidden("tu cuenta fue rechazada")),
        "desactivado" => Err(ApiError::forbidden("tu cuenta está desactivada")),
        _ => Err(ApiError::forbidden("tu cuenta no está aprobada")),
    }
}

/// Usuario aprobado. Es el extractor de casi toda la API: un pendiente
/// con token válido no puede hacer nada más que consultar `/api/yo`.
struct AuthUser(Usuario);

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(AuthUser(autenticar(parts, state, false)?))
    }
}

/// Usuario aprobado o pendiente (solo para `GET /api/yo`: el cliente lo
/// usa para saber que sigue pendiente sin poder usar el resto).
struct AuthUserConPendiente(Usuario);

impl FromRequestParts<AppState> for AuthUserConPendiente {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(AuthUserConPendiente(autenticar(parts, state, true)?))
    }
}

/// Usuario aprobado y administrador (endpoints `/api/admin/...`).
struct AdminUser(Usuario);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let usuario = autenticar(parts, state, false)?;
        if !usuario.es_admin {
            return Err(ApiError::forbidden(
                "solo el administrador puede hacer esto",
            ));
        }
        Ok(AdminUser(usuario))
    }
}

// ---------------------------------------------------------------------------
// Handlers REST: cuentas
// ---------------------------------------------------------------------------

async fn salud() -> Json<Value> {
    Json(json!({ "ok": true }))
}

/// Versión más reciente de la app para la actualización automática.
/// Público y sin datos sensibles: solo anuncia qué versión hay, dónde
/// descargar el APK y las notas. Se controla con variables de entorno
/// en Render (VERSION_APP, URL_APK, NOTAS_VERSION); sin configurarlas
/// devuelve la versión base y URL vacía, y el cliente no ofrece nada.
async fn version_app() -> Json<Value> {
    let version = std::env::var("VERSION_APP")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "0.6.0".to_string());
    let url_descarga = std::env::var("URL_APK").unwrap_or_default();
    let notas = std::env::var("NOTAS_VERSION").unwrap_or_default();
    Json(json!({
        "version": version,
        "url_descarga": url_descarga,
        "notas": notas,
    }))
}

/// Servidores ICE para las llamadas WebRTC (`GET /api/ice`, solo
/// aprobados: las credenciales TURN no se regalan a cualquiera).
/// Se controla con `ICE_SERVERS_JSON` (array JSON tal cual lo espera
/// `RTCPeerConnection`). Sin la variable: STUN de Google + TURN
/// público de OpenRelay (openrelay.metered.ca, credenciales públicas
/// conocidas) para atravesar NAT simétrico/CGNAT en pruebas. Para uso
/// serio conviene TURN propio (coturn) y ponerlo en la variable:
/// OpenRelay es compartido, sin garantías y puede dejar de funcionar.
async fn servidores_ice(AuthUser(_usuario): AuthUser) -> Json<Value> {
    let por_defecto = json!([
        { "urls": "stun:stun.l.google.com:19302" },
        { "urls": "stun:stun1.l.google.com:19302" },
        {
            "urls": [
                "turn:openrelay.metered.ca:80",
                "turn:openrelay.metered.ca:443",
                "turn:openrelay.metered.ca:443?transport=tcp"
            ],
            "username": "openrelayproject",
            "credential": "openrelayproject"
        }
    ]);
    let ice_servers = std::env::var("ICE_SERVERS_JSON")
        .ok()
        .and_then(|texto| serde_json::from_str::<Value>(&texto).ok())
        .filter(|valor| valor.is_array() && !valor.as_array().unwrap().is_empty())
        .unwrap_or(por_defecto);
    Json(json!({ "iceServers": ice_servers }))
}

/// Registro con acceso limitado:
/// - El admin NO se registra desde la app: se siembra desde el
///   entorno (ADMIN_USUARIO + ADMIN_CLAVE). Solo sin variables y con
///   la BD vacía el primer registro queda admin (bootstrap).
/// - Con un código de invitación válido y sin usar, aprobado (el código
///   se consume; inválido o usado es 400, aunque fueras el primero/admin).
/// - Sin código, queda "pendiente" hasta que el admin lo apruebe.
/// En todos los casos se devuelve token: el pendiente puede entrar a
/// consultar su estado en `/api/yo`, pero nada más.
async fn registro(
    State(state): State<AppState>,
    Json(entrada): Json<RegistroEntrada>,
) -> ApiResult<(StatusCode, Json<AuthRespuesta>)> {
    let nombre = validar_nombre(&entrada.nombre)?;
    if entrada.clave.chars().count() < 4 {
        return Err(ApiError::bad_request(
            "la clave debe tener al menos 4 caracteres",
        ));
    }
    let codigo_invitacion = entrada
        .codigo_invitacion
        .as_deref()
        .map(normalizar_codigo)
        .filter(|codigo| !codigo.is_empty());

    // Hash fuera del bloqueo de la base de datos (argon2 es lento a propósito).
    let sal = SaltString::generate(&mut OsRng);
    let clave_hash = Argon2::default()
        .hash_password(entrada.clave.as_bytes(), &sal)
        .map_err(|e| {
            eprintln!("error al hashear la clave: {e}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "error interno")
        })?
        .to_string();

    // Todo lo demás bajo el mismo bloqueo: comprobar invitación, contar
    // usuarios y crear la cuenta es atómico frente a otros registros.
    let db = state.db();
    if db::nombre_en_uso(&db, &nombre)? {
        return Err(ApiError::conflict("ese nombre ya está registrado"));
    }
    if let Some(codigo) = &codigo_invitacion {
        if !db::invitacion_disponible(&db, codigo)? {
            return Err(ApiError::bad_request(
                "el código de invitación no es válido o ya se usó",
            ));
        }
    }

    // Admin: SOLO se siembra desde el entorno (ADMIN_USUARIO +
    // ADMIN_CLAVE al arrancar). Registrarse desde la app nunca da
    // admin si ya existe uno o si hay admin de entorno configurado.
    // Único bootstrap: BD vacía y sin ADMIN_USUARIO -> el primer
    // registro queda admin para no dejar la instalación sin gobierno.
    let es_primero = db::contar_usuarios(&db)? == 0;
    let bootstrap = es_primero
        && state.admin_usuario.is_none()
        && !db::hay_admin(&db)?;
    let (estado, es_admin) = if bootstrap {
        ("aprobado", true)
    } else if codigo_invitacion.is_some() {
        ("aprobado", false)
    } else {
        ("pendiente", false)
    };

    let codigo_publico = db::generar_codigo_publico_unico(&db)?;
    let usuario = db::crear_usuario(
        &db,
        &nombre,
        &clave_hash,
        &codigo_publico,
        estado,
        es_admin,
    )?;
    if let Some(codigo) = &codigo_invitacion {
        // Ya se comprobó disponible bajo este mismo bloqueo: se consume.
        db::marcar_invitacion_usada(&db, codigo, usuario.id)?;
    }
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

    // El pendiente sí entra (token limitado a /api/yo); rechazado y
    // desactivado no entran ni con la clave correcta.
    match usuario.estado.as_str() {
        "aprobado" | "pendiente" => {}
        "rechazado" => return Err(ApiError::forbidden("tu cuenta fue rechazada")),
        "desactivado" => return Err(ApiError::forbidden("tu cuenta está desactivada")),
        _ => return Err(ApiError::forbidden("tu cuenta no está aprobada")),
    }

    let token = generar_token();
    {
        let db = state.db();
        db::crear_sesion(&db, usuario.id, &token)?;
    }
    Ok(Json(AuthRespuesta { token, usuario }))
}

/// Quién soy (vale también para pendientes: así el cliente sabe su estado).
async fn yo(AuthUserConPendiente(usuario): AuthUserConPendiente) -> Json<Usuario> {
    Json(usuario)
}

/// Publica (o rota) mi clave pública. Solo aprobados. Es un JWK en JSON
/// como string opaco: se valida que parsea como JSON y el tamaño, nada
/// más; el servidor no la interpreta.
async fn publicar_clave_publica(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<ClavePublicaEntrada>,
) -> ApiResult<Json<Usuario>> {
    let clave_publica = entrada.clave_publica.trim().to_owned();
    if clave_publica.is_empty() || clave_publica.len() > MAX_CLAVE_PUBLICA {
        return Err(ApiError::bad_request(
            "la clave pública debe ser un JWK en JSON de máximo 2 KB",
        ));
    }
    if serde_json::from_str::<Value>(&clave_publica).is_err() {
        return Err(ApiError::bad_request(
            "la clave pública debe ser un JWK en JSON válido",
        ));
    }
    let db = state.db();
    let actualizado = db::actualizar_clave_publica(&db, usuario.id, &clave_publica)?
        .ok_or_else(|| ApiError::not_found("el usuario no existe"))?;
    Ok(Json(actualizado))
}

/// Decodifica base64 estándar (con o sin relleno `=`). Sin crate extra:
/// solo se usa para la foto de perfil, con límite de tamaño previo.
fn decodificar_base64(texto: &str) -> Option<Vec<u8>> {
    fn valor(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let limpio: Vec<u8> = texto.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let sin_relleno: &[u8] = match limpio.iter().position(|b| *b == b'=') {
        Some(pos) => &limpio[..pos],
        None => &limpio,
    };
    if sin_relleno.len() % 4 == 1 {
        return None;
    }
    let mut salida = Vec::with_capacity(sin_relleno.len() * 3 / 4 + 3);
    for grupo in sin_relleno.chunks(4) {
        let mut acumulador: u32 = 0;
        for (i, b) in grupo.iter().enumerate() {
            acumulador |= valor(*b)? << (18 - 6 * i);
        }
        salida.push((acumulador >> 16) as u8);
        if grupo.len() > 2 {
            salida.push((acumulador >> 8) as u8);
        }
        if grupo.len() > 3 {
            salida.push(acumulador as u8);
        }
    }
    Some(salida)
}

/// Máximo de la foto de perfil ya decodificada: 512 KB (el cliente la
/// reduce a máx. 512px JPEG, así que sobra; esto solo frena abusos).
const MAX_FOTO_PERFIL: usize = 512 * 1024;

/// Pone/cambia mi foto de perfil (`foto_base64` JPEG) o la quita
/// (`null`/vacío). Devuelve mi `Usuario` actualizado.
///
/// OJO, honesto: la foto NO va cifrada E2EE como los mensajes. El
/// servidor la almacena (columna `foto_perfil`) y solo la sirve al
/// propio usuario y a sus amigos aceptados (ver `obtener_foto`).
async fn poner_foto_perfil(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<FotoPerfilEntrada>,
) -> ApiResult<Json<Usuario>> {
    let foto_base64 = entrada
        .foto_base64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let db = state.db();
    let actualizado = match foto_base64 {
        None => db::borrar_foto_perfil(&db, usuario.id)?,
        Some(texto) => {
            // 512 KB en base64 son ~700 KB de texto; más es abuso.
            if texto.len() > MAX_FOTO_PERFIL * 4 / 3 + 1024 {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "la foto de perfil es demasiado grande",
                ));
            }
            let bytes = decodificar_base64(texto).ok_or_else(|| {
                ApiError::bad_request("foto_base64 debe ser base64 válido")
            })?;
            if bytes.len() > MAX_FOTO_PERFIL {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "la foto de perfil es demasiado grande",
                ));
            }
            // Solo JPEG (lo que produce el cliente al reducir): cabecera
            // FF D8 FF. Nada de servir otro tipo disfrazado.
            if bytes.len() < 3 || bytes[0] != 0xFF || bytes[1] != 0xD8 || bytes[2] != 0xFF {
                return Err(ApiError::bad_request(
                    "la foto de perfil debe ser un JPEG",
                ));
            }
            db::guardar_foto_perfil(&db, usuario.id, &bytes)?
        }
    };
    let actualizado =
        actualizado.ok_or_else(|| ApiError::not_found("el usuario no existe"))?;
    Ok(Json(actualizado))
}

/// Foto de perfil de un usuario. Solo el propio usuario o un amigo
/// aceptado; para cualquier otro (o si no tiene foto) es 404, igual que
/// si no existiera: no se revela quién tiene foto ni quién existe.
async fn obtener_foto(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Response> {
    let foto = {
        let db = state.db();
        if usuario_id != usuario.id && !db::son_amigos(&db, usuario.id, usuario_id)? {
            return Err(ApiError::not_found("la foto no existe"));
        }
        db::obtener_foto_perfil(&db, usuario_id)?
            .ok_or_else(|| ApiError::not_found("la foto no existe"))?
    };
    Ok((
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        foto,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Handlers REST: administración (solo es_admin)
// ---------------------------------------------------------------------------

/// Crea un código de invitación de registro de un solo uso: `INV-XXXXXX`.
async fn crear_invitacion(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
) -> ApiResult<Json<InvitacionRespuesta>> {
    let db = state.db();
    let mut codigo = format!("INV-{}", db::generar_codigo_aleatorio(6));
    for _ in 0..20 {
        if !db::invitacion_codigo_existe(&db, &codigo)? {
            break;
        }
        codigo = format!("INV-{}", db::generar_codigo_aleatorio(6));
    }
    db::crear_invitacion(&db, &codigo, admin.id)?;
    Ok(Json(InvitacionRespuesta { codigo }))
}

async fn listar_usuarios_admin(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<Json<Vec<Usuario>>> {
    let db = state.db();
    Ok(Json(db::listar_usuarios(&db)?))
}

/// Cambios de estado que puede hacer el admin sobre otro usuario:
/// - aprobar: pendiente o rechazado -> aprobado (aprobado: sin cambio).
/// - rechazar: solo pendientes -> rechazado, y se borran sus sesiones.
/// - desactivar: cualquiera menos uno mismo -> desactivado, se borran
///   sus sesiones y se le cierran los WebSocket abiertos.
/// - activar: desactivado -> aprobado (aprobado: sin cambio).
fn cambiar_estado_usuario(
    state: &AppState,
    admin: &Usuario,
    usuario_id: i64,
    accion: &str,
) -> ApiResult<Usuario> {
    let (actualizado, desconectar) = {
        let db = state.db();
        let objetivo = db::usuario_por_id(&db, usuario_id)?
            .ok_or_else(|| ApiError::not_found("el usuario no existe"))?;
        // La cuenta admin sembrada desde el entorno no se desactiva ni
        // se rechaza desde el panel: se gobierna desde Render.
        if state.admin_sembrado
            && matches!(accion, "desactivar" | "rechazar")
            && state
                .admin_usuario
                .as_deref()
                .map_or(false, |a| a.to_lowercase() == objetivo.nombre.to_lowercase())
        {
            return Err(ApiError::forbidden(
                "la cuenta admin del entorno no se puede desactivar desde la app",
            ));
        }

        let nuevo_estado = match (accion, objetivo.estado.as_str()) {
            ("aprobar", "pendiente") | ("aprobar", "rechazado") => "aprobado",
            ("aprobar", "aprobado") => "aprobado",
            ("aprobar", _) => {
                return Err(ApiError::bad_request(
                    "ese usuario está desactivado; usa activar",
                ))
            }
            ("rechazar", "pendiente") => "rechazado",
            ("rechazar", _) => {
                return Err(ApiError::bad_request(
                    "solo se puede rechazar a usuarios pendientes",
                ))
            }
            ("desactivar", _) => {
                if objetivo.id == admin.id {
                    return Err(ApiError::bad_request(
                        "no puedes desactivarte a ti mismo",
                    ));
                }
                "desactivado"
            }
            ("activar", "desactivado") | ("activar", "aprobado") => "aprobado",
            ("activar", _) => {
                return Err(ApiError::bad_request(
                    "ese usuario no está desactivado; usa aprobar",
                ))
            }
            _ => return Err(ApiError::bad_request("acción no reconocida")),
        };

        let actualizado = db::actualizar_estado(&db, usuario_id, nuevo_estado)?
            .ok_or_else(|| ApiError::not_found("el usuario no existe"))?;
        // Rechazado/desactivado: sus tokens dejan de valer al instante.
        let desconectar = matches!(nuevo_estado, "rechazado" | "desactivado");
        if desconectar {
            db::borrar_sesiones_de_usuario(&db, usuario_id)?;
        }
        (actualizado, desconectar)
    };

    if desconectar {
        // Cerrar también los sockets abiertos y avisar a sus amigos de
        // que ya no está en línea (la limpieza del socket repetirá el
        // aviso de presencia, sin daño).
        state.desconectar_usuario(usuario_id);
        state.difundir_presencia_amigos(usuario_id, false);
        let salas: Vec<Sala> = {
            let db = state.db();
            db::salas_de_usuario(&db, usuario_id).unwrap_or_default()
        };
        for sala in salas {
            state.difundir_presencia(sala.id);
        }
    }
    Ok(actualizado)
}

async fn aprobar_usuario(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Json<Usuario>> {
    Ok(Json(
        cambiar_estado_usuario(&state, &admin, usuario_id, "aprobar")?,
    ))
}

async fn rechazar_usuario(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Json<Usuario>> {
    Ok(Json(
        cambiar_estado_usuario(&state, &admin, usuario_id, "rechazar")?,
    ))
}

async fn desactivar_usuario(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Json<Usuario>> {
    Ok(Json(
        cambiar_estado_usuario(&state, &admin, usuario_id, "desactivar")?,
    ))
}

async fn activar_usuario(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Json<Usuario>> {
    Ok(Json(
        cambiar_estado_usuario(&state, &admin, usuario_id, "activar")?,
    ))
}

// ---------------------------------------------------------------------------
// Handlers REST: amigos
// ---------------------------------------------------------------------------

/// Busca un usuario por su `codigo_publico` EXACTO (nada de buscar por
/// nombre ni listar gente: solo se encuentra a quien te compartió su
/// código). Solo usuarios aprobados y nunca uno mismo; en cualquier otro
/// caso, 404 sin revelar si existe.
async fn buscar_usuario(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Query(consulta): Query<BuscarQuery>,
) -> ApiResult<Json<BuscarRespuesta>> {
    let codigo = normalizar_codigo(&consulta.codigo);
    let db = state.db();
    let encontrado = db::usuario_por_codigo_publico(&db, &codigo)?
        .filter(|u| u.estado == "aprobado" && u.id != usuario.id)
        .ok_or_else(|| ApiError::not_found("no hay ningún usuario con ese código"))?;

    let relacion = match db::amistad_entre(&db, usuario.id, encontrado.id)? {
        None => "ninguna",
        Some(amistad) if amistad.estado == "aceptada" => "amigos",
        Some(amistad) if amistad.solicitante_id == usuario.id => "enviada",
        Some(_) => "recibida",
    };
    Ok(Json(BuscarRespuesta {
        usuario: UsuarioBuscado {
            id: encontrado.id,
            nombre: encontrado.nombre,
            codigo_publico: encontrado.codigo_publico,
            clave_publica: encontrado.clave_publica,
        },
        relacion: relacion.to_owned(),
    }))
}

/// Pide amistad por `codigo_publico`. Si el otro ya te había pedido a ti,
/// la solicitud se acepta automáticamente. Repetir la petición es
/// idempotente. Avisa por WS a la otra parte (`{tipo:"amistad"}`).
async fn solicitar_amistad(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<SolicitarAmistadEntrada>,
) -> ApiResult<Json<SolicitarAmistadRespuesta>> {
    let codigo = normalizar_codigo(&entrada.codigo_publico);
    if codigo == usuario.codigo_publico {
        return Err(ApiError::bad_request("no puedes agregarte a ti mismo"));
    }

    let (destinatario, estado) = {
        let db = state.db();
        let destinatario = db::usuario_por_codigo_publico(&db, &codigo)?
            .filter(|u| u.estado == "aprobado")
            .ok_or_else(|| ApiError::not_found("no hay ningún usuario con ese código"))?;

        let estado = match db::amistad_entre(&db, usuario.id, destinatario.id)? {
            Some(amistad) if amistad.estado == "aceptada" => "aceptada",
            Some(amistad) if amistad.solicitante_id == usuario.id => "pendiente",
            Some(amistad) => {
                // El otro ya me había solicitado: se acepta al momento.
                db::aceptar_solicitud(&db, amistad.id)?;
                "aceptada"
            }
            None => {
                db::crear_solicitud_amistad(&db, usuario.id, destinatario.id)?;
                "pendiente"
            }
        };
        (destinatario, estado)
    };

    state.notificar_amistad(destinatario.id, &usuario, estado);
    Ok(Json(SolicitarAmistadRespuesta {
        ok: true,
        estado: estado.to_owned(),
    }))
}

/// Mis amigos (con `en_linea`: solo entre amigos se revela), las
/// solicitudes recibidas y las enviadas.
async fn listar_amigos(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
) -> ApiResult<Json<AmigosRespuesta>> {
    let (amigos, recibidas, enviadas) = {
        let db = state.db();
        (
            db::amigos_de(&db, usuario.id)?,
            db::solicitudes_recibidas(&db, usuario.id)?,
            db::solicitudes_enviadas(&db, usuario.id)?,
        )
    };
    let amigos = amigos
        .into_iter()
        .map(|amigo| {
            let en_linea = state.esta_en_linea(amigo.id);
            AmigoConPresencia {
                usuario: UsuarioReducido::from(&amigo),
                en_linea,
            }
        })
        .collect();
    let reducir = |solicitudes: Vec<SolicitudConUsuario>| {
        solicitudes
            .into_iter()
            .map(|s| SolicitudRespuesta {
                solicitud_id: s.solicitud_id,
                usuario: UsuarioReducido::from(&s.usuario),
            })
            .collect::<Vec<_>>()
    };
    Ok(Json(AmigosRespuesta {
        amigos,
        recibidas: reducir(recibidas),
        enviadas: reducir(enviadas),
    }))
}

/// Acepta una solicitud recibida. Solo el destinatario puede aceptarla.
async fn aceptar_amistad(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(solicitud_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let solicitante_id = {
        let db = state.db();
        let solicitud = db::solicitud_por_id(&db, solicitud_id)?
            .ok_or_else(|| ApiError::not_found("la solicitud no existe"))?;
        if solicitud.destinatario_id != usuario.id {
            return Err(ApiError::forbidden(
                "solo quien recibió la solicitud puede aceptarla",
            ));
        }
        if solicitud.estado != "pendiente" {
            return Err(ApiError::bad_request("la solicitud ya no está pendiente"));
        }
        db::aceptar_solicitud(&db, solicitud_id)?;
        solicitud.solicitante_id
    };
    state.notificar_amistad(solicitante_id, &usuario, "aceptada");
    Ok(Json(json!({ "ok": true })))
}

/// Rechaza una solicitud recibida (borra la fila: se puede volver a
/// pedir en el futuro). No se avisa al solicitante.
async fn rechazar_amistad(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(solicitud_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let solicitud = db::solicitud_por_id(&db, solicitud_id)?
        .ok_or_else(|| ApiError::not_found("la solicitud no existe"))?;
    if solicitud.destinatario_id != usuario.id {
        return Err(ApiError::forbidden(
            "solo quien recibió la solicitud puede rechazarla",
        ));
    }
    if solicitud.estado != "pendiente" {
        return Err(ApiError::bad_request("la solicitud ya no está pendiente"));
    }
    db::borrar_solicitud(&db, solicitud_id)?;
    Ok(Json(json!({ "ok": true })))
}

/// Elimina una amistad (o cancela una solicitud pendiente con ese
/// usuario). Idempotente: si no había relación, también es `{ok:true}`.
async fn eliminar_amigo(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(usuario_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    db::borrar_amistad_entre(&db, usuario.id, usuario_id)?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Handlers REST: salas
// ---------------------------------------------------------------------------

async fn crear_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<CrearSala>,
) -> ApiResult<Json<Sala>> {
    let nombre = validar_nombre(&entrada.nombre)?;
    let db = state.db();

    // Código único de 6 caracteres; reintenta si choca con uno existente.
    let mut codigo = generar_codigo_sala();
    for _ in 0..20 {
        if !db::codigo_sala_en_uso(&db, &codigo)? {
            break;
        }
        codigo = generar_codigo_sala();
    }

    let sala = db::crear_sala(&db, &nombre, &codigo, usuario.id)?;
    Ok(Json(sala))
}

async fn unirse_a_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Json(entrada): Json<UnirseSala>,
) -> ApiResult<Json<Sala>> {
    let codigo = normalizar_codigo(&entrada.codigo);
    let db = state.db();

    let sala = db::sala_por_codigo(&db, &codigo)?
        .ok_or_else(|| ApiError::not_found("no hay ninguna sala con ese código"))?;
    // Unirse dos veces no es error: simplemente ya eres miembro. Solo los
    // aprobados llegan aquí (extractor AuthUser), así que las salas son
    // solo entre aprobados. Ojo: un miembro nuevo no ve el historial
    // anterior, porque nadie cifró copias para él.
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

/// Miembros de una sala (solo miembros), en vista reducida: id, nombre,
/// clave pública (el cliente la necesita para cifrar la copia de cada
/// uno) y si tiene foto. SIN `codigo_publico`: compartir grupo con
/// alguien no debe revelar su ID CF para agregarlo sin que lo comparta.
async fn miembros_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Vec<UsuarioReducido>>> {
    let db = state.db();
    exigir_miembro(&db, sala_id, usuario.id)?;
    let miembros = db::miembros(&db, sala_id)?
        .iter()
        .map(UsuarioReducido::from)
        .collect();
    Ok(Json(miembros))
}

// ---------------------------------------------------------------------------
// Handlers REST: mensajes cifrados
// ---------------------------------------------------------------------------

/// Envía un mensaje de texto cifrado a una sala. Las copias deben ser
/// exactamente para los miembros actuales (autor incluido, con copia
/// para sí mismo). El plaintext puede ser lo que el cliente quiera
/// (texto, ubicación…): el servidor solo ve ciphertext. Con
/// `expira_en`/`duracion_segundos` el mensaje es efímero. Devuelve la
/// vista del autor y difunde a cada destinatario su copia por WS.
async fn enviar_mensaje_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    Json(entrada): Json<EnviarCopias>,
) -> ApiResult<Json<MensajeCifrado>> {
    let expira_en = resolver_expiracion(
        entrada.expira_en.as_deref(),
        entrada.duracion_segundos,
    )?;
    let mensaje = {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
        let miembros = db::miembros_ids(&db, sala_id)?;
        validar_copias(
            &entrada.copias,
            &miembros,
            "las copias deben ser exactamente para los miembros actuales de la sala",
        )?;
        db::insertar_mensaje_cifrado(
            &db,
            Some(sala_id),
            None,
            usuario.id,
            "texto",
            None,
            &entrada.copias,
            expira_en.as_deref(),
        )?
    };
    state.difundir_mensaje(&mensaje, &entrada.copias);
    Ok(Json(mensaje))
}

/// Envía un DM cifrado. Exige amistad aceptada y copias exactamente para
/// {autor, amigo}. Efímero igual que en sala, con los mismos campos.
async fn enviar_mensaje_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
    Json(entrada): Json<EnviarCopias>,
) -> ApiResult<Json<MensajeCifrado>> {
    let expira_en = resolver_expiracion(
        entrada.expira_en.as_deref(),
        entrada.duracion_segundos,
    )?;
    let mensaje = {
        let db = state.db();
        obtener_otro_usuario(&db, otro_id, true)?;
        exigir_amistad(&db, usuario.id, otro_id)?;
        // Consigo mismo: una sola copia (la propia).
        let esperados: Vec<i64> = if otro_id == usuario.id {
            vec![usuario.id]
        } else {
            vec![usuario.id, otro_id]
        };
        validar_copias(
            &entrada.copias,
            &esperados,
            "las copias deben ser exactamente para ti y para tu amigo",
        )?;
        db::insertar_mensaje_cifrado(
            &db,
            None,
            Some(otro_id),
            usuario.id,
            "texto",
            None,
            &entrada.copias,
            expira_en.as_deref(),
        )?
    };
    state.difundir_mensaje(&mensaje, &entrada.copias);
    Ok(Json(mensaje))
}

/// Historial de una sala: solo mensajes de los que tengo copia y que
/// no han expirado. Antes de servirlo se pasa la limpieza de
/// expirados (borra copias/blob y avisa por WS); aun si esa limpieza
/// fallara, la consulta filtra los vencidos y nunca los devuelve.
async fn historial_mensajes_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Vec<MensajeCifrado>>> {
    limpiar_expirados(&state).await;
    let (mensajes, estados) = {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
        let mensajes = db::mensajes_de_sala_para(&db, sala_id, usuario.id)?;
        // Descargar el historial cuenta como entregado.
        let ids: Vec<i64> = mensajes.iter().map(|m| m.id).collect();
        let estados = db::marcar_entregados_lista(&db, usuario.id, &ids)
            .unwrap_or_default();
        (mensajes, estados)
    };
    state.notificar_estados(&estados);
    Ok(Json(mensajes))
}

/// Historial DM con un amigo: solo mis copias, sin expirados. Exige
/// amistad aceptada. Limpieza previa igual que en sala.
async fn historial_mensajes_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
) -> ApiResult<Json<Vec<MensajeCifrado>>> {
    limpiar_expirados(&state).await;
    let (mensajes, estados) = {
        let db = state.db();
        obtener_otro_usuario(&db, otro_id, false)?;
        exigir_amistad(&db, usuario.id, otro_id)?;
        let mensajes = db::mensajes_dm_para(&db, usuario.id, otro_id)?;
        let ids: Vec<i64> = mensajes.iter().map(|m| m.id).collect();
        let estados = db::marcar_entregados_lista(&db, usuario.id, &ids)
            .unwrap_or_default();
        (mensajes, estados)
    };
    state.notificar_estados(&estados);
    Ok(Json(mensajes))
}

/// Marca leídos los mensajes ajenos de una sala al abrirla y avisa a
/// cada autor por WS. Solo miembros; cada quien marca solo su copia.
async fn marcar_leidos_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let estados = {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
        db::marcar_leidos_conversacion(&db, usuario.id, Some(sala_id), None)?
    };
    state.notificar_estados(&estados);
    Ok(Json(json!({ "ok": true, "actualizados": estados.len() })))
}

/// Igual para un DM (consigo mismo no hay nada que marcar: leído ya).
async fn marcar_leidos_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let estados = {
        let db = state.db();
        obtener_otro_usuario(&db, otro_id, false)?;
        exigir_amistad(&db, usuario.id, otro_id)?;
        db::marcar_leidos_conversacion(&db, usuario.id, None, Some(otro_id))?
    };
    state.notificar_estados(&estados);
    Ok(Json(json!({ "ok": true, "actualizados": estados.len() })))
}

// ---------------------------------------------------------------------------
// Handlers REST: conversaciones (vista principal: DM 1 a 1 + grupos)
// ---------------------------------------------------------------------------

/// Una conversación en la lista propia del usuario. En DM, `id` es el
/// `usuario_id` del amigo, `codigo` es null y `en_linea` dice si está
/// conectado (solo entre amigos se revela); en grupo, `id` es el
/// `sala_id` y `en_linea` es null. El `codigo_publico` CF del amigo no
/// viaja: no hace falta para chatear y nadie debe ver el ID de otro
/// sin que se lo comparta.
#[derive(Serialize)]
struct ConversacionRespuesta {
    /// "dm" | "grupo"
    tipo: String,
    id: i64,
    nombre: String,
    codigo: Option<String>,
    tiene_foto: bool,
    en_linea: Option<bool>,
    ultimo_mensaje_en: Option<String>,
}

/// Lista propia mezclando DM y grupos, ordenada por actividad reciente
/// (último mensaje del que tengo copia) descendente. Incluye DM con
/// todos los amigos aceptados aunque aún no haya mensajes
/// (`ultimo_mensaje_en: null`, al final) y todos mis grupos.
async fn listar_conversaciones(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
) -> ApiResult<Json<Vec<ConversacionRespuesta>>> {
    let conversaciones = {
        let db = state.db();
        db::conversaciones_de_usuario(&db, usuario.id)?
    };
    let respuesta = conversaciones
        .into_iter()
        .map(|conversacion| {
            let en_linea = if conversacion.tipo == "dm" {
                Some(state.esta_en_linea(conversacion.id))
            } else {
                None
            };
            ConversacionRespuesta {
                tipo: conversacion.tipo,
                id: conversacion.id,
                nombre: conversacion.nombre,
                codigo: conversacion.codigo,
                tiene_foto: conversacion.tiene_foto,
                en_linea,
                ultimo_mensaje_en: conversacion.ultimo_mensaje_en,
            }
        })
        .collect();
    Ok(Json(respuesta))
}

// ---------------------------------------------------------------------------
// Handlers REST: archivos cifrados
// ---------------------------------------------------------------------------

/// Destino de una subida de archivo: una sala (grupo) o un DM.
#[derive(Clone, Copy)]
enum DestinoArchivo {
    Sala(i64),
    Dm(i64),
}

/// Valida que el autor puede subir a ese destino y devuelve el conjunto
/// exacto de destinatarios que deben traer las copias. Se llama antes de
/// leer el multipart (fallar rápido) y otra vez al insertar (la
/// membresía/amistad pudo cambiar durante la subida).
fn destinatarios_para_archivo(
    db: &ConexionDb,
    usuario_id: i64,
    destino: DestinoArchivo,
) -> ApiResult<Vec<i64>> {
    match destino {
        DestinoArchivo::Sala(sala_id) => {
            exigir_miembro(db, sala_id, usuario_id)?;
            Ok(db::miembros_ids(db, sala_id)?)
        }
        DestinoArchivo::Dm(otro_id) => {
            obtener_otro_usuario(db, otro_id, true)?;
            exigir_amistad(db, usuario_id, otro_id)?;
            // Consigo mismo: una sola copia (la propia).
            if otro_id == usuario_id {
                Ok(vec![usuario_id])
            } else {
                Ok(vec![usuario_id, otro_id])
            }
        }
    }
}

/// Subida común de archivo cifrado (sala o DM). Multipart con:
/// - campo `archivo`: el blob cifrado opaco (máx. 50 MB). El servidor no
///   clasifica extensión, nombre ni content-type del campo: foto,
///   vídeo, nota de voz (audio), documento o lo que sea son el mismo
///   blob opaco; en disco va con nombre aleatorio `.bin` y no se sirve
///   por ninguna URL pública. Solo se valida tamaño (no vacío, ≤50 MB)
///   y la autorización de la conversación.
/// - campo `copias`: string JSON con el array de copias por destinatario
///   (el plaintext de cada copia lleva la clave del archivo, el mime,
///   el nombre real, la duración de la nota de voz, etc.; eso es
///   asunto del cliente).
/// - campos opcionales `expira_en` / `duracion_segundos` (texto, solo
///   uno de los dos): hacen efímero el mensaje de archivo igual que
///   uno de texto; al vencer se borran copias y blob. La duración
///   cuenta desde que el servidor acepta la subida, no desde que
///   empieza a llegar.
/// Crea el mensaje tipo "archivo" con sus copias, difunde personalizado
/// y devuelve la vista del autor.
async fn subir_archivo_comun(
    state: &AppState,
    usuario: &Usuario,
    destino: DestinoArchivo,
    multipart: Multipart,
) -> ApiResult<Json<MensajeCifrado>> {
    // Nombre en disco aleatorio, sin extensión útil: no revela tipo ni
    // nombre original, y no es adivinable.
    let mut aleatorio = [0u8; 16];
    rand::thread_rng().fill(&mut aleatorio);
    let nombre_disco = format!(
        "{}.bin",
        aleatorio.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let ruta = state.uploads_dir.join(&nombre_disco);

    match procesar_subida_archivo(state, usuario, destino, multipart, &nombre_disco).await {
        Ok(mensaje) => Ok(Json(mensaje)),
        Err(error) => {
            // Ningún error deja blobs huérfanos en disco.
            let _ = tokio::fs::remove_file(&ruta).await;
            Err(error)
        }
    }
}

async fn procesar_subida_archivo(
    state: &AppState,
    usuario: &Usuario,
    destino: DestinoArchivo,
    mut multipart: Multipart,
    nombre_disco: &str,
) -> ApiResult<MensajeCifrado> {
    // Autorización antes de aceptar un solo byte.
    {
        let db = state.db();
        destinatarios_para_archivo(&db, usuario.id, destino)?;
    }

    let ruta = state.uploads_dir.join(nombre_disco);
    let mut tamano_archivo: Option<u64> = None;
    // Con Postgres el blob se acumula en memoria (máx. 50 MB, ya
    // acotado abajo) y se guarda en `archivos.datos`; con SQLite se
    // escribe a disco en streaming como siempre.
    let mut datos_archivo: Option<Vec<u8>> = None;
    let mut copias_json: Option<String> = None;
    let mut expira_en_campo: Option<String> = None;
    let mut duracion_campo: Option<String> = None;

    while let Some(mut campo) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("multipart inválido: {e}")))?
    {
        match campo.name() {
            Some("archivo") if tamano_archivo.is_none() => {
                let mut archivo_disco = if state.blobs_en_bd {
                    None
                } else {
                    Some(tokio::fs::File::create(&ruta).await.map_err(|e| {
                        eprintln!("no se pudo crear {}: {e}", ruta.display());
                        ApiError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "no se pudo guardar el archivo",
                        )
                    })?)
                };
                let mut datos: Vec<u8> = Vec::new();
                let mut total: u64 = 0;
                loop {
                    match campo.chunk().await {
                        Ok(Some(trozo)) => {
                            total += trozo.len() as u64;
                            if total > LIMITE_ARCHIVO {
                                return Err(ApiError::new(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "el archivo supera el límite de 50 MB",
                                ));
                            }
                            if let Some(archivo) = archivo_disco.as_mut() {
                                archivo.write_all(&trozo).await.map_err(|e| {
                                    eprintln!(
                                        "error escribiendo {}: {e}",
                                        ruta.display()
                                    );
                                    ApiError::new(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "no se pudo guardar el archivo",
                                    )
                                })?;
                            } else {
                                datos.extend_from_slice(&trozo);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            return Err(ApiError::bad_request(format!(
                                "multipart inválido: {e}"
                            )))
                        }
                    }
                }
                drop(archivo_disco);
                if total == 0 {
                    return Err(ApiError::bad_request("el archivo está vacío"));
                }
                tamano_archivo = Some(total);
                if state.blobs_en_bd {
                    datos_archivo = Some(datos);
                }
            }
            Some("copias") if copias_json.is_none() => {
                let texto = campo.text().await.map_err(|e| {
                    ApiError::bad_request(format!("multipart inválido: {e}"))
                })?;
                if texto.len() > MAX_COPIAS_JSON {
                    return Err(ApiError::bad_request(
                        "el campo \"copias\" es demasiado grande",
                    ));
                }
                copias_json = Some(texto);
            }
            Some("expira_en") if expira_en_campo.is_none() => {
                let texto = campo.text().await.map_err(|e| {
                    ApiError::bad_request(format!("multipart inválido: {e}"))
                })?;
                if texto.len() > 64 {
                    return Err(ApiError::bad_request("expira_en es demasiado largo"));
                }
                expira_en_campo = Some(texto);
            }
            Some("duracion_segundos") if duracion_campo.is_none() => {
                let texto = campo.text().await.map_err(|e| {
                    ApiError::bad_request(format!("multipart inválido: {e}"))
                })?;
                if texto.len() > 32 {
                    return Err(ApiError::bad_request(
                        "duracion_segundos es demasiado largo",
                    ));
                }
                duracion_campo = Some(texto);
            }
            _ => {
                // Campo desconocido o repetido: se drena y se ignora.
                loop {
                    match campo.chunk().await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(e) => {
                            return Err(ApiError::bad_request(format!(
                                "multipart inválido: {e}"
                            )))
                        }
                    }
                }
            }
        }
    }

    let tamano = tamano_archivo
        .ok_or_else(|| ApiError::bad_request("falta el campo \"archivo\""))?;
    let copias_json =
        copias_json.ok_or_else(|| ApiError::bad_request("falta el campo \"copias\""))?;
    let copias: Vec<CopiaEntrada> = serde_json::from_str(&copias_json).map_err(|_| {
        ApiError::bad_request(
            "el campo \"copias\" debe ser un array JSON de {destinatario_id, iv, ciphertext}",
        )
    })?;
    // Expiración opcional del mensaje de archivo (efímero). Se resuelve
    // al aceptar la subida: la duración no corre mientras el blob llega.
    let duracion_segundos: Option<i64> = match &duracion_campo {
        Some(texto) => Some(texto.trim().parse().map_err(|_| {
            ApiError::bad_request("duracion_segundos debe ser un entero de segundos")
        })?),
        None => None,
    };
    let expira_en = resolver_expiracion(expira_en_campo.as_deref(), duracion_segundos)?;

    let (sala_id, dm_para) = match destino {
        DestinoArchivo::Sala(sala_id) => (Some(sala_id), None),
        DestinoArchivo::Dm(otro_id) => (None, Some(otro_id)),
    };
    let mensaje_error = match destino {
        DestinoArchivo::Sala(_) => {
            "las copias deben ser exactamente para los miembros actuales de la sala"
        }
        DestinoArchivo::Dm(_) => "las copias deben ser exactamente para ti y para tu amigo",
    };

    let mensaje = {
        let db = state.db();
        // Revalidar al insertar: membresía/amistad y conjunto exacto.
        let esperados = destinatarios_para_archivo(&db, usuario.id, destino)?;
        validar_copias(&copias, &esperados, mensaje_error)?;

        let archivo = db::insertar_archivo(
            &db,
            usuario.id,
            sala_id,
            dm_para,
            nombre_disco,
            tamano as i64,
            datos_archivo.as_deref(),
        )?;
        match db::insertar_mensaje_cifrado(
            &db,
            sala_id,
            dm_para,
            usuario.id,
            "archivo",
            Some(archivo.id),
            &copias,
            expira_en.as_deref(),
        ) {
            Ok(mensaje) => mensaje,
            Err(error) => {
                // No dejar el registro del archivo huérfano; el blob lo
                // borra quien llama al ver el error.
                let _ = db::borrar_archivo(&db, archivo.id);
                return Err(error.into());
            }
        }
    };

    state.difundir_mensaje(&mensaje, &copias);
    Ok(mensaje)
}

async fn subir_archivo_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    multipart: Multipart,
) -> ApiResult<Json<MensajeCifrado>> {
    subir_archivo_comun(&state, &usuario, DestinoArchivo::Sala(sala_id), multipart).await
}

async fn subir_archivo_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
    multipart: Multipart,
) -> ApiResult<Json<MensajeCifrado>> {
    subir_archivo_comun(&state, &usuario, DestinoArchivo::Dm(otro_id), multipart).await
}


// ---------------------------------------------------------------------------
// Permiso de descarga de multimedia (ambos propietarios)
// ---------------------------------------------------------------------------
// Cada propietario tiene su interruptor por conversación. Descargar
// fuera de la app (?descargar=1) solo se permite si TODOS lo tienen
// activado: DM = ambos, grupo = todos los miembros actuales, chat
// consigo mismo = uno mismo. Ver dentro de la app no cambia.

#[derive(Deserialize)]
struct PermisoDescargaEntrada {
    permitir: bool,
}

/// Clave y propietarios de una conversación DM o sala.
fn conversacion_descarga(
    db: &ConexionDb,
    usuario_id: i64,
    sala_id: Option<i64>,
    dm_con: Option<i64>,
) -> ApiResult<(String, Vec<i64>)> {
    if let Some(sala_id) = sala_id {
        exigir_miembro(db, sala_id, usuario_id)?;
        let miembros = db::miembros_ids(db, sala_id)?;
        Ok((format!("sala:{sala_id}"), miembros))
    } else {
        let otro = dm_con.ok_or_else(|| ApiError::bad_request("falta conversación"))?;
        exigir_amistad(db, usuario_id, otro)?;
        let (a, b) = if usuario_id <= otro {
            (usuario_id, otro)
        } else {
            (otro, usuario_id)
        };
        let propietarios = if a == b { vec![a] } else { vec![a, b] };
        Ok((format!("dm:{a}:{b}"), propietarios))
    }
}

fn estado_permiso_descarga(
    db: &ConexionDb,
    usuario_id: i64,
    clave: &str,
    propietarios: &[i64],
) -> ApiResult<Value> {
    let mut faltan = 0i64;
    let mut mi_permiso = false;
    for propietario in propietarios {
        let permiso = db::permiso_descarga_de(db, *propietario, clave)?;
        if *propietario == usuario_id {
            mi_permiso = permiso;
        }
        if !permiso {
            faltan += 1;
        }
    }
    Ok(json!({
        "mi_permiso": mi_permiso,
        "todos": faltan == 0,
        "faltan": faltan,
        "propietarios": propietarios.len(),
    }))
}

async fn obtener_permiso_descarga_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let (clave, propietarios) =
        conversacion_descarga(&db, usuario.id, None, Some(otro_id))?;
    Ok(Json(estado_permiso_descarga(&db, usuario.id, &clave, &propietarios)?))
}

async fn poner_permiso_descarga_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
    Json(entrada): Json<PermisoDescargaEntrada>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let (clave, propietarios) =
        conversacion_descarga(&db, usuario.id, None, Some(otro_id))?;
    db::poner_permiso_descarga(&db, usuario.id, &clave, entrada.permitir)?;
    Ok(Json(estado_permiso_descarga(&db, usuario.id, &clave, &propietarios)?))
}

async fn obtener_permiso_descarga_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let (clave, propietarios) =
        conversacion_descarga(&db, usuario.id, Some(sala_id), None)?;
    Ok(Json(estado_permiso_descarga(&db, usuario.id, &clave, &propietarios)?))
}

async fn poner_permiso_descarga_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    Json(entrada): Json<PermisoDescargaEntrada>,
) -> ApiResult<Json<Value>> {
    let db = state.db();
    let (clave, propietarios) =
        conversacion_descarga(&db, usuario.id, Some(sala_id), None)?;
    db::poner_permiso_descarga(&db, usuario.id, &clave, entrada.permitir)?;
    Ok(Json(estado_permiso_descarga(&db, usuario.id, &clave, &propietarios)?))
}

#[derive(Deserialize)]
struct DescargarQuery {
    #[serde(default)]
    descargar: Option<String>,
}

/// Descarga del blob cifrado. Bearer obligatorio y autorización real:
/// solo el autor o quien tiene copia del mensaje de ese archivo. Ser
/// miembro de la sala NO basta (quien entró después no tiene copia ni
/// la clave). Sin autorización se responde 404, igual que si no
/// existiera, para no revelar qué ids hay; y lo mismo si el mensaje
/// era efímero y ya venció, aunque el blob aún no se haya borrado
/// físicamente. No existe ninguna ruta pública tipo `/archivos/{nombre}`.
async fn descargar_archivo(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(archivo_id): Path<i64>,
    Query(consulta): Query<DescargarQuery>,
) -> ApiResult<Response> {
    let (nombre_disco, datos_en_bd) = {
        let db = state.db();
        let archivo = db::obtener_archivo(&db, archivo_id)?
            .ok_or_else(|| ApiError::not_found("el archivo no existe"))?;
        if !db::usuario_puede_descargar(&db, archivo_id, usuario.id)? {
            return Err(ApiError::not_found("el archivo no existe"));
        }
        // Descargar FUERA de la app exige el permiso de todos los
        // propietarios de la conversación. Ver dentro no lo exige.
        let quiere_descargar = matches!(
            consulta.descargar.as_deref(),
            Some("1") | Some("true") | Some("si")
        );
        if quiere_descargar {
            let dm_con = if archivo.sala_id.is_none() {
                // En DM, el otro propietario es dm_para o el autor.
                Some(if archivo.autor_id == usuario.id {
                    archivo.dm_para.unwrap_or(usuario.id)
                } else {
                    archivo.autor_id
                })
            } else {
                None
            };
            let (clave, propietarios) = conversacion_descarga(
                &db, usuario.id, archivo.sala_id, dm_con,
            )?;
            let estado = estado_permiso_descarga(
                &db, usuario.id, &clave, &propietarios,
            )?;
            if estado["todos"] != json!(true) {
                return Err(ApiError::forbidden(
                    "la descarga necesita el permiso de todos en esta conversación",
                ));
            }
        }
        // Con Postgres el blob vive en la BD; en SQLite (o archivos
        // anteriores a v0.6.0) está en disco y esto viene None.
        let datos_en_bd = db::obtener_datos_archivo(&db, archivo_id)?;
        (archivo.nombre_disco, datos_en_bd)
    };

    let contenido = match datos_en_bd {
        Some(datos) => datos,
        None => {
            // Defensa en profundidad: el nombre viene de la BD (lo
            // generamos nosotros), pero jamás debe poder salir de
            // uploads/.
            if !es_nombre_disco_seguro(&nombre_disco) {
                return Err(ApiError::not_found("el archivo no existe"));
            }
            let ruta = state.uploads_dir.join(&nombre_disco);
            tokio::fs::read(&ruta)
                .await
                .map_err(|_| ApiError::not_found("el archivo no existe"))?
        }
    };

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        contenido,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Handlers REST: eventos cifrados (en grupo o en DM)
// ---------------------------------------------------------------------------

/// Eventos de una sala: solo los que tienen copia para mí.
async fn listar_eventos_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
) -> ApiResult<Json<Vec<EventoCifrado>>> {
    let db = state.db();
    exigir_miembro(&db, sala_id, usuario.id)?;
    Ok(Json(db::eventos_de_sala_para(&db, sala_id, usuario.id)?))
}

/// Eventos de un DM con un amigo: solo los que tienen copia para mí.
async fn listar_eventos_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
) -> ApiResult<Json<Vec<EventoCifrado>>> {
    let db = state.db();
    obtener_otro_usuario(&db, otro_id, false)?;
    exigir_amistad(&db, usuario.id, otro_id)?;
    Ok(Json(db::eventos_dm_para(&db, usuario.id, otro_id)?))
}

/// Crea un evento cifrado en una sala. El servidor solo usa `fecha_hora`
/// (para el recordatorio); título/descripción van en las copias.
async fn crear_evento_sala(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(sala_id): Path<i64>,
    Json(entrada): Json<CrearEvento>,
) -> ApiResult<Json<EventoCifrado>> {
    if parsear_fecha(&entrada.fecha_hora).is_none() {
        return Err(ApiError::bad_request(
            "fecha_hora debe ser ISO 8601, p. ej. 2026-12-31T20:00:00-06:00",
        ));
    }
    let evento = {
        let db = state.db();
        exigir_miembro(&db, sala_id, usuario.id)?;
        let miembros = db::miembros_ids(&db, sala_id)?;
        validar_copias(
            &entrada.copias,
            &miembros,
            "las copias deben ser exactamente para los miembros actuales de la sala",
        )?;
        db::insertar_evento_cifrado(
            &db,
            Some(sala_id),
            None,
            usuario.id,
            &entrada.fecha_hora,
            &entrada.copias,
        )?
    };
    state.difundir_evento("evento", &evento, &entrada.copias);
    Ok(Json(evento))
}

/// Crea un evento cifrado en un DM. Exige amistad y copias exactamente
/// para {autor, amigo}.
async fn crear_evento_dm(
    State(state): State<AppState>,
    AuthUser(usuario): AuthUser,
    Path(otro_id): Path<i64>,
    Json(entrada): Json<CrearEvento>,
) -> ApiResult<Json<EventoCifrado>> {
    if parsear_fecha(&entrada.fecha_hora).is_none() {
        return Err(ApiError::bad_request(
            "fecha_hora debe ser ISO 8601, p. ej. 2026-12-31T20:00:00-06:00",
        ));
    }
    let evento = {
        let db = state.db();
        obtener_otro_usuario(&db, otro_id, true)?;
        exigir_amistad(&db, usuario.id, otro_id)?;
        let esperados: Vec<i64> = if otro_id == usuario.id {
            vec![usuario.id]
        } else {
            vec![usuario.id, otro_id]
        };
        validar_copias(
            &entrada.copias,
            &esperados,
            "las copias deben ser exactamente para ti y para tu amigo",
        )?;
        db::insertar_evento_cifrado(
            &db,
            None,
            Some(otro_id),
            usuario.id,
            &entrada.fecha_hora,
            &entrada.copias,
        )?
    };
    state.difundir_evento("evento", &evento, &entrada.copias);
    Ok(Json(evento))
}

/// Solo quien creó el evento puede borrarlo (borra también las copias).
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
// WebSocket (solo aprobados; difusión personalizada)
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
        Some(usuario) if usuario.estado == "aprobado" => {
            upgrade.on_upgrade(move |socket| manejar_socket(socket, state, usuario))
        }
        // Token válido pero cuenta no aprobada: el WS es solo para
        // aprobados (el pendiente solo puede consultar /api/yo).
        Some(usuario) => {
            let mensaje = match usuario.estado.as_str() {
                "pendiente" => "tu cuenta está pendiente de aprobación",
                "rechazado" => "tu cuenta fue rechazada",
                "desactivado" => "tu cuenta está desactivada",
                _ => "tu cuenta no está aprobada",
            };
            ApiError::forbidden(mensaje).into_response()
        }
        None => ApiError::unauthorized("token inválido").into_response(),
    }
}

async fn manejar_socket(socket: WebSocket, state: AppState, usuario: Usuario) {
    let (mut emisor_ws, mut receptor_ws) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let conexion_id: u64 = rand::thread_rng().gen();

    let ya_estaba_en_linea = state.esta_en_linea(usuario.id);
    state
        .clientes()
        .entry(usuario.id)
        .or_default()
        .push((conexion_id, tx.clone()));
    if !ya_estaba_en_linea {
        // Primera conexión: avisar a sus amigos (solo a ellos).
        state.difundir_presencia_amigos(usuario.id, true);
    }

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
                // Revalidar en cada mensaje: si el admin desactivó la
                // cuenta con el socket abierto, se corta aquí (además
                // de borrarle las sesiones y cerrarle las conexiones).
                let sigue_aprobado = {
                    let db = state.db();
                    db::usuario_por_id(&db, usuario.id)
                        .ok()
                        .flatten()
                        .map_or(false, |u| u.estado == "aprobado")
                };
                if !sigue_aprobado {
                    break;
                }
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

    if !state.esta_en_linea(usuario.id) {
        // Última conexión: avisar a sus amigos y refrescar la presencia
        // (personalizada) en sus salas.
        state.difundir_presencia_amigos(usuario.id, false);
        let salas: Vec<Sala> = {
            let db = state.db();
            db::salas_de_usuario(&db, usuario.id).unwrap_or_default()
        };
        for sala in salas {
            state.difundir_presencia(sala.id);
        }
    }
}

/// Envía `{tipo:"error", error:"..."}` solo a quien originó el problema.
fn enviar_error_ws(state: &AppState, usuario_id: i64, mensaje: &str) {
    let payload = json!({ "tipo": "error", "error": mensaje }).to_string();
    state.enviar_a_usuario(usuario_id, &payload);
}

/// Mensajes entrantes del cliente. Solo dos:
/// - `{tipo:"entrar_sala", sala_id}`: pide la presencia de la sala (se
///   difunde personalizada: cada quien ve solo a sus amigos conectados).
/// - `{tipo:"senal", para, sala_id?, datos}`: señalización WebRTC e
///   invitaciones de llamada. Exige amistad aceptada entre ambos; si
///   viene `sala_id`, además ambos deben ser miembros de esa sala.
/// Los mensajes de chat NO viajan por WS: van por REST cifrados con
/// fan-out (`POST .../mensajes`), y el servidor los difunde por aquí.
fn procesar_mensaje_ws(state: &AppState, usuario: &Usuario, texto: &str) {
    let valor: Value = match serde_json::from_str(texto) {
        Ok(valor) => valor,
        Err(_) => {
            enviar_error_ws(state, usuario.id, "mensaje JSON inválido");
            return;
        }
    };

    match valor.get("tipo").and_then(Value::as_str) {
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

        // {tipo:"senal", para, sala_id?, datos} — `datos` es JSON libre
        // del cliente ({clase:"invitacion"|"aceptar"|"rechazar"|"colgar"|
        // "offer"|"answer"|"ice", ...}). Solo entre amigos aceptados:
        // sin amistad no hay llamadas, ni siquiera compartiendo sala.
        Some("senal") => {
            let para = valor.get("para").and_then(Value::as_i64);
            let sala_id = match valor.get("sala_id") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_i64() {
                    Some(sala_id) => Some(sala_id),
                    None => {
                        enviar_error_ws(state, usuario.id, "sala_id no es válido");
                        return;
                    }
                },
            };
            let datos = valor.get("datos").cloned().unwrap_or(Value::Null);
            let para = match para {
                Some(para) if para != usuario.id => para,
                _ => {
                    enviar_error_ws(state, usuario.id, "falta para o es uno mismo");
                    return;
                }
            };

            {
                let db = state.db();
                let destino_aprobado = db::usuario_por_id(&db, para)
                    .ok()
                    .flatten()
                    .map_or(false, |u| u.estado == "aprobado");
                if !destino_aprobado {
                    enviar_error_ws(state, usuario.id, "el usuario destino no está disponible");
                    return;
                }
                if let Err(error) = exigir_amistad(&db, usuario.id, para) {
                    enviar_error_ws(state, usuario.id, &error.1);
                    return;
                }
                if let Some(sala_id) = sala_id {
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

        Some("mensaje") => enviar_error_ws(
            state,
            usuario.id,
            "los mensajes se envían por REST cifrados (POST /api/salas/{id}/mensajes o /api/dm/{usuario_id}/mensajes)",
        ),
        _ => enviar_error_ws(state, usuario.id, "tipo de mensaje no reconocido"),
    }
}

// ---------------------------------------------------------------------------
// Mensajes efímeros: limpieza y aviso de borrado
// ---------------------------------------------------------------------------

/// Borra los mensajes efímeros vencidos (copias + mensaje en la BD vía
/// `db::limpiar_mensajes_expirados`), elimina de disco el blob de los
/// de archivo que ya no adjunta ningún mensaje, y avisa por WS a cada
/// destinatario que tenía copia:
/// `{tipo:"mensaje_expirado", mensaje_id, sala_id, dm_con, expira_en}`
/// (`dm_con` recalculado para el receptor, como en `mensaje`).
/// Quien esté desconectado no recibe el aviso, pero el historial ya
/// no le devolverá el mensaje: la garantía no depende del WS.
/// Un error de BD se registra y se sigue: historial y descarga
/// filtran expirados aunque la limpieza física falle.
async fn limpiar_expirados(state: &AppState) {
    let borrados = {
        let db = state.db();
        match db::limpiar_mensajes_expirados(&db) {
            Ok(borrados) => borrados,
            Err(e) => {
                eprintln!("limpieza de expirados: error de base de datos: {e}");
                return;
            }
        }
    };
    if borrados.is_empty() {
        return;
    }
    for mensaje in &borrados {
        if let Some(nombre_disco) = &mensaje.nombre_disco {
            if es_nombre_disco_seguro(nombre_disco) {
                let ruta = state.uploads_dir.join(nombre_disco);
                if let Err(e) = tokio::fs::remove_file(&ruta).await {
                    // Que ya no esté (p. ej. disco efímero de Render)
                    // no es un error: el objetivo era que no quedara.
                    if e.kind() != std::io::ErrorKind::NotFound {
                        eprintln!(
                            "limpieza de expirados: no se pudo borrar {}: {e}",
                            ruta.display()
                        );
                    }
                }
            }
        }
        for destinatario_id in &mensaje.destinatarios {
            let dm_con = mensaje.dm_para.map(|para| {
                if mensaje.autor_id == *destinatario_id {
                    para
                } else {
                    mensaje.autor_id
                }
            });
            let payload = json!({
                "tipo": "mensaje_expirado",
                "mensaje_id": mensaje.id,
                "sala_id": mensaje.sala_id,
                "dm_con": dm_con,
                "expira_en": mensaje.expira_en,
            })
            .to_string();
            state.enviar_a_usuario(*destinatario_id, &payload);
        }
    }
    println!(
        "limpieza de expirados: {} mensaje(s) borrado(s)",
        borrados.len()
    );
}

/// Cada 30 segundos borra los efímeros vencidos y avisa por WS. El
/// primer tick de `interval` es inmediato, así que también limpia al
/// arrancar (además de la pasada explícita en `main` antes de
/// escuchar). 30 s acota cuánto puede sobrevivir físicamente un blob
/// vencido con el servidor en marcha; servirlo, nunca: historial y
/// descarga filtran por expiración en la propia consulta.
async fn tarea_limpieza_expirados(state: AppState) {
    let mut intervalo = tokio::time::interval(Duration::from_secs(30));
    loop {
        intervalo.tick().await;
        limpiar_expirados(&state).await;
    }
}

// ---------------------------------------------------------------------------
// Recordatorios de eventos
// ---------------------------------------------------------------------------

/// Cada 60 segundos busca eventos sin avisar que empiecen en los próximos
/// 15 minutos, los marca como avisados y difunde
/// `{tipo:"recordatorio", evento}` personalizado a cada destinatario con
/// copia (en grupo o en DM). El servidor solo usa `fecha_hora`.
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

        let mut por_avisar: Vec<db::EventoBase> = Vec::new();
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
            let copias: Vec<CopiaEntrada> = {
                let db = state.db();
                db::copias_de_evento(&db, evento.id).unwrap_or_default()
            };
            // Vista base con la copia del creador; difundir_evento pone
            // la copia de cada destinatario y recalcula dm_con.
            let copia_creador = copias
                .iter()
                .find(|c| c.destinatario_id == evento.creado_por);
            let Some(copia_creador) = copia_creador else {
                continue;
            };
            let evento_vista = EventoCifrado {
                id: evento.id,
                sala_id: evento.sala_id,
                // Vista del creador: en DM, el "otro" es dm_para.
                dm_con: evento.dm_para,
                fecha_hora: evento.fecha_hora.clone(),
                creado_por: evento.creado_por,
                creado_en: evento.creado_en.clone(),
                iv: copia_creador.iv.clone(),
                ciphertext: copia_creador.ciphertext.clone(),
            };
            state.difundir_evento("recordatorio", &evento_vista, &copias);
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
    let uploads_dir =
        PathBuf::from(std::env::var("UPLOADS_DIR").unwrap_or_else(|_| "uploads".to_owned()));
    // Admin por entorno (opcional): solo se siembra con ADMIN_USUARIO
    // + ADMIN_CLAVE; nadie se registra como admin desde la app.
    let admin_usuario = std::env::var("ADMIN_USUARIO")
        .ok()
        .map(|valor| valor.trim().to_owned())
        .filter(|valor| !valor.is_empty());

    // Política de borrado tras entrega: preparada pero DESACTIVADA.
    // Aunque la variable venga en true, no se borra nada: cambiaría
    // el historial que hoy ven los clientes y requiere aprobación
    // expresa de Diego (impacto documentado en
    // servidor/migraciones/README.md). La expiración de efímeros
    // existente no depende de esto y sigue igual.
    let borrar_tras_entrega = std::env::var("BORRAR_TRAS_ENTREGA")
        .map(|valor| matches!(valor.trim().to_lowercase().as_str(), "true" | "1" | "si"))
        .unwrap_or(false);
    if borrar_tras_entrega {
        eprintln!(
            "BORRAR_TRAS_ENTREGA=true: la política de borrado tras              entrega aún no está aprobada ni implementada; se sigue              conservando el historial como hasta ahora"
        );
    }

    // Postgres (Neon) si hay DATABASE_URL; SQLite si no. Con
    // Postgres los blobs van a la BD y `uploads/` ni se crea.
    let conexion = ConexionDb::abrir_desde_entorno()
        .unwrap_or_else(|e| panic!("no se pudo abrir la base de datos: {e}"));
    let blobs_en_bd = conexion.es_postgres();
    if blobs_en_bd {
        println!("base de datos: Postgres (DATABASE_URL); blobs en archivos.datos");
    } else {
        println!("base de datos: SQLite (sin DATABASE_URL); blobs en disco");
        std::fs::create_dir_all(&uploads_dir)
            .unwrap_or_else(|e| panic!("no se pudo crear {}: {e}", uploads_dir.display()));
    }
    db::crear_esquema(&conexion).expect("no se pudo crear el esquema de la base de datos");
    // Admin persistente por entorno: con ADMIN_USUARIO + ADMIN_CLAVE la
    // cuenta se crea o se actualiza (clave incluida) en cada arranque,
    // así sobrevive al disco efímero de Render sin registrarla a mano.
    // La clave solo vive en el entorno; aquí se hashea con argon2 y no
    // se imprime nunca.
    let admin_clave = std::env::var("ADMIN_CLAVE")
        .ok()
        .filter(|valor| !valor.is_empty());
    match (&admin_usuario, &admin_clave) {
        (Some(admin), Some(clave)) => {
            let sal = SaltString::generate(&mut OsRng);
            match Argon2::default().hash_password(clave.as_bytes(), &sal) {
                Ok(hash) => match db::asegurar_admin_env(&conexion, admin, &hash.to_string()) {
                    Ok(true) => println!("ADMIN_USUARIO: {admin} creado como admin aprobado"),
                    Ok(false) => {
                        println!("ADMIN_USUARIO: {admin} actualizado como admin aprobado")
                    }
                    Err(e) => eprintln!("ADMIN_USUARIO: error asegurando a {admin}: {e}"),
                },
                Err(e) => eprintln!("ADMIN_USUARIO: error al hashear la clave: {e}"),
            }
        }
        (Some(admin), None) => {
            // Sin ADMIN_CLAVE no se siembra ni se promueve a nadie: el
            // admin no se crea registrándose desde la app.
            eprintln!(
                "ADMIN_USUARIO={admin} sin ADMIN_CLAVE: no se siembra admin;                  define también ADMIN_CLAVE en el entorno"
            );
        }
        _ => {}
    }

    let admin_sembrado = admin_usuario.is_some() && admin_clave.is_some();
    let state = AppState {
        db: Arc::new(Mutex::new(conexion)),
        uploads_dir,
        blobs_en_bd,
        clientes: Arc::new(Mutex::new(HashMap::new())),
        admin_usuario,
        admin_sembrado,
    };

    // Efímeros vencidos mientras el servidor estuvo apagado: se borran
    // (copias y blobs) antes de aceptar la primera petición. Sin
    // clientes WS aún, el aviso de borrado es un no-op; el historial
    // filtrado es la garantía para quien reconecte.
    limpiar_expirados(&state).await;
    tokio::spawn(tarea_limpieza_expirados(state.clone()));
    tokio::spawn(tarea_recordatorios(state.clone()));

    // OJO: todos los parámetros de ruta se llaman {id} aunque en el
    // contrato se lean {usuario_id}/{solicitud_id}: axum/matchit entra en
    // pánico si dos rutas usan nombres distintos en la misma posición
    // (p. ej. /api/amigos/{solicitud_id}/aceptar y /api/amigos/{usuario_id}).
    // La URL es la misma; el nombre solo vive en el código.
    let app = Router::new()
        .route("/api/salud", get(salud))
        .route("/api/version", get(version_app))
        .route("/api/ice", get(servidores_ice))
        .route("/api/registro", post(registro))
        .route("/api/login", post(login))
        .route("/api/yo", get(yo))
        .route("/api/clave-publica", post(publicar_clave_publica))
        .route("/api/foto-perfil", post(poner_foto_perfil))
        .route("/api/usuarios/{id}/foto", get(obtener_foto))
        .route("/api/admin/invitaciones", post(crear_invitacion))
        .route("/api/admin/usuarios", get(listar_usuarios_admin))
        .route("/api/admin/usuarios/{id}/aprobar", post(aprobar_usuario))
        .route("/api/admin/usuarios/{id}/rechazar", post(rechazar_usuario))
        .route(
            "/api/admin/usuarios/{id}/desactivar",
            post(desactivar_usuario),
        )
        .route("/api/admin/usuarios/{id}/activar", post(activar_usuario))
        .route("/api/usuarios/buscar", get(buscar_usuario))
        .route("/api/amigos/solicitar", post(solicitar_amistad))
        .route("/api/amigos", get(listar_amigos))
        .route("/api/amigos/{id}/aceptar", post(aceptar_amistad))
        .route("/api/amigos/{id}/rechazar", post(rechazar_amistad))
        .route("/api/amigos/{id}", delete(eliminar_amigo))
        .route("/api/conversaciones", get(listar_conversaciones))
        .route("/api/salas", post(crear_sala).get(listar_salas))
        .route("/api/salas/unirse", post(unirse_a_sala))
        .route("/api/salas/{id}/miembros", get(miembros_sala))
        .route(
            "/api/salas/{id}/mensajes",
            get(historial_mensajes_sala)
                .post(enviar_mensaje_sala)
                .layer(DefaultBodyLimit::max(LIMITE_CUERPO_COPIAS)),
        )
        .route(
            "/api/salas/{id}/archivos",
            post(subir_archivo_sala).layer(DefaultBodyLimit::max(LIMITE_CUERPO_MULTIPART)),
        )
        .route(
            "/api/salas/{id}/eventos",
            get(listar_eventos_sala)
                .post(crear_evento_sala)
                .layer(DefaultBodyLimit::max(LIMITE_CUERPO_COPIAS)),
        )
        .route(
            "/api/dm/{id}/mensajes",
            get(historial_mensajes_dm)
                .post(enviar_mensaje_dm)
                .layer(DefaultBodyLimit::max(LIMITE_CUERPO_COPIAS)),
        )
        .route(
            "/api/dm/{id}/archivos",
            post(subir_archivo_dm).layer(DefaultBodyLimit::max(LIMITE_CUERPO_MULTIPART)),
        )
        .route(
            "/api/dm/{id}/eventos",
            get(listar_eventos_dm)
                .post(crear_evento_dm)
                .layer(DefaultBodyLimit::max(LIMITE_CUERPO_COPIAS)),
        )
        .route("/api/salas/{id}/leidos", post(marcar_leidos_sala))
        .route("/api/dm/{id}/leidos", post(marcar_leidos_dm))
        .route(
            "/api/dm/{id}/permiso-descarga",
            get(obtener_permiso_descarga_dm).post(poner_permiso_descarga_dm),
        )
        .route(
            "/api/salas/{id}/permiso-descarga",
            get(obtener_permiso_descarga_sala).post(poner_permiso_descarga_sala),
        )
        .route("/api/archivos/{id}", get(descargar_archivo))
        .route("/api/eventos/{id}", delete(borrar_evento))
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
