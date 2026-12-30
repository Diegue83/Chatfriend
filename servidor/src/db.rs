//! Capa de datos: TODO el SQL vive en este módulo.
//!
//! Los handlers de `main.rs` nunca escriben SQL; llaman a estas funciones
//! por entidad pasándoles la conexión. Esa es la costura para cambiar de
//! motor sin reescribir la aplicación.
//!
//! ## Migración futura a Postgres (p. ej. en Render, donde el disco es efímero)
//!
//! Hoy: SQLite vía rusqlite, una conexión tras un `Mutex` en `AppState`.
//! Con Postgres cambiaría solo este módulo (y el tipo de conexión en
//! `AppState`), así:
//!
//! - Driver: `sqlx` (con pool `PgPool`, async) o `tokio-postgres`. Las
//!   funciones de aquí pasarían a ser `async fn` recibiendo `&PgPool` en
//!   vez de `&Connection`, y `DbError` sería `sqlx::Error`. Los handlers
//!   solo tendrían que añadir `.await` a las llamadas.
//! - Placeholders: `?1, ?2, ...` (SQLite) -> `$1, $2, ...` (Postgres).
//!   Por eso aquí se usa SQL estándar portable: `LOWER(...)` para comparar
//!   nombres sin distinguir mayúsculas (en vez de `COLLATE NOCASE`),
//!   subconsultas `EXISTS`, joins y `ORDER BY` comunes.
//! - Esquema: `INTEGER PRIMARY KEY AUTOINCREMENT` -> `BIGINT GENERATED
//!   ALWAYS AS IDENTITY` (o `BIGSERIAL`); los `PRAGMA` desaparecen;
//!   `avisado INTEGER 0/1` -> `BOOLEAN`; para unicidad de nombre sin
//!   distinguir mayúsculas, índice único sobre `LOWER(nombre)`.
//! - Ids generados: `last_insert_rowid()` -> cláusula `RETURNING id` en
//!   el `INSERT`. Ya está encapsulado dentro de cada función `crear_*` /
//!   `insertar_*`, así que fuera de aquí nadie lo nota.
//! - `EXISTS(...)` en SQLite devuelve 0/1 y rusqlite lo mapea a `bool`;
//!   en Postgres devuelve `boolean` directamente: mismo código de uso.
//! - La cadena de conexión vendría de `DATABASE_URL` (Render la inyecta)
//!   en vez de `DATABASE_PATH`.

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// Error de la capa de datos. Al migrar a Postgres sería `sqlx::Error`;
/// `main.rs` solo lo convierte a respuesta 500, sin mirar su interior.
pub type DbError = rusqlite::Error;
pub type DbResult<T> = Result<T, DbError>;

// ---------------------------------------------------------------------------
// Entidades (también son el formato JSON de la API)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct Usuario {
    pub id: i64,
    pub nombre: String,
}

#[derive(Serialize)]
pub struct Sala {
    pub id: i64,
    pub nombre: String,
    pub codigo: String,
}

#[derive(Serialize)]
pub struct Mensaje {
    pub id: i64,
    pub sala_id: i64,
    pub autor_id: i64,
    pub autor_nombre: String,
    /// Texto del mensaje; cadena vacía cuando es un archivo.
    pub texto: String,
    pub archivo_url: Option<String>,
    /// "foto" | "video" | null
    pub archivo_tipo: Option<String>,
    pub creado_en: String,
}

#[derive(Serialize)]
pub struct Evento {
    pub id: i64,
    pub sala_id: i64,
    pub titulo: String,
    pub descripcion: String,
    pub fecha_hora: String,
    pub creado_por: i64,
    pub creado_en: String,
}

fn ahora_iso() -> String {
    Utc::now().to_rfc3339()
}

// ---------------------------------------------------------------------------
// Esquema
// ---------------------------------------------------------------------------

pub fn crear_esquema(db: &Connection) -> DbResult<()> {
    db.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS usuarios (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre     TEXT NOT NULL UNIQUE,
            clave_hash TEXT NOT NULL,
            creado_en  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sesiones (
            token      TEXT PRIMARY KEY,
            usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS salas (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre     TEXT NOT NULL,
            codigo     TEXT NOT NULL UNIQUE,
            creado_por INTEGER NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sala_miembros (
            sala_id    INTEGER NOT NULL REFERENCES salas(id),
            usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
            PRIMARY KEY (sala_id, usuario_id)
        );

        CREATE TABLE IF NOT EXISTS mensajes (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            sala_id      INTEGER NOT NULL REFERENCES salas(id),
            autor_id     INTEGER NOT NULL REFERENCES usuarios(id),
            texto        TEXT NOT NULL DEFAULT '',
            archivo_url  TEXT,
            archivo_tipo TEXT,
            creado_en    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS eventos (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            sala_id     INTEGER NOT NULL REFERENCES salas(id),
            titulo      TEXT NOT NULL,
            descripcion TEXT NOT NULL DEFAULT '',
            fecha_hora  TEXT NOT NULL,
            creado_por  INTEGER NOT NULL REFERENCES usuarios(id),
            creado_en   TEXT NOT NULL,
            avisado     INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_mensajes_sala ON mensajes(sala_id, id);
        CREATE INDEX IF NOT EXISTS idx_eventos_sala ON eventos(sala_id, fecha_hora);
        CREATE INDEX IF NOT EXISTS idx_miembros_usuario ON sala_miembros(usuario_id);
        ",
    )
}

// ---------------------------------------------------------------------------
// Usuarios y sesiones
// ---------------------------------------------------------------------------

/// ¿Ya hay un usuario con ese nombre? (sin distinguir mayúsculas)
pub fn nombre_en_uso(db: &Connection, nombre: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE LOWER(nombre) = LOWER(?1))",
        params![nombre],
        |row| row.get::<_, bool>(0),
    )
}

pub fn crear_usuario(db: &Connection, nombre: &str, clave_hash: &str) -> DbResult<Usuario> {
    db.execute(
        "INSERT INTO usuarios (nombre, clave_hash, creado_en) VALUES (?1, ?2, ?3)",
        params![nombre, clave_hash, ahora_iso()],
    )?;
    Ok(Usuario {
        id: db.last_insert_rowid(),
        nombre: nombre.to_owned(),
    })
}

/// Usuario y hash de su clave, para verificar el login.
/// Busca sin distinguir mayúsculas.
pub fn buscar_credenciales(
    db: &Connection,
    nombre: &str,
) -> DbResult<Option<(Usuario, String)>> {
    db.query_row(
        "SELECT id, nombre, clave_hash FROM usuarios
         WHERE LOWER(nombre) = LOWER(?1)",
        params![nombre],
        |row| {
            Ok((
                Usuario {
                    id: row.get(0)?,
                    nombre: row.get(1)?,
                },
                row.get::<_, String>(2)?,
            ))
        },
    )
    .optional()
}

pub fn crear_sesion(db: &Connection, usuario_id: i64, token: &str) -> DbResult<()> {
    db.execute(
        "INSERT INTO sesiones (token, usuario_id, creado_en) VALUES (?1, ?2, ?3)",
        params![token, usuario_id, ahora_iso()],
    )?;
    Ok(())
}

pub fn usuario_por_token(db: &Connection, token: &str) -> DbResult<Option<Usuario>> {
    db.query_row(
        "SELECT u.id, u.nombre FROM sesiones s
         JOIN usuarios u ON u.id = s.usuario_id
         WHERE s.token = ?1",
        params![token],
        |row| {
            Ok(Usuario {
                id: row.get(0)?,
                nombre: row.get(1)?,
            })
        },
    )
    .optional()
}

// ---------------------------------------------------------------------------
// Salas y miembros
// ---------------------------------------------------------------------------

pub fn codigo_en_uso(db: &Connection, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM salas WHERE codigo = ?1)",
        params![codigo],
        |row| row.get::<_, bool>(0),
    )
}

/// Crea la sala y deja al creador como miembro.
pub fn crear_sala(
    db: &Connection,
    nombre: &str,
    codigo: &str,
    creado_por: i64,
) -> DbResult<Sala> {
    db.execute(
        "INSERT INTO salas (nombre, codigo, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4)",
        params![nombre, codigo, creado_por, ahora_iso()],
    )?;
    let sala = Sala {
        id: db.last_insert_rowid(),
        nombre: nombre.to_owned(),
        codigo: codigo.to_owned(),
    };
    agregar_miembro(db, sala.id, creado_por)?;
    Ok(sala)
}

pub fn sala_por_codigo(db: &Connection, codigo: &str) -> DbResult<Option<Sala>> {
    db.query_row(
        "SELECT id, nombre, codigo FROM salas WHERE codigo = ?1",
        params![codigo],
        |row| {
            Ok(Sala {
                id: row.get(0)?,
                nombre: row.get(1)?,
                codigo: row.get(2)?,
            })
        },
    )
    .optional()
}

pub fn sala_existe(db: &Connection, sala_id: i64) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM salas WHERE id = ?1)",
        params![sala_id],
        |row| row.get::<_, bool>(0),
    )
}

pub fn es_miembro(db: &Connection, sala_id: i64, usuario_id: i64) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sala_miembros
                       WHERE sala_id = ?1 AND usuario_id = ?2)",
        params![sala_id, usuario_id],
        |row| row.get::<_, bool>(0),
    )
}

/// Añade un miembro; si ya lo era, no hace nada (unirse dos veces no es
/// error). Comprobar-e-insertar en vez de `INSERT OR IGNORE` /
/// `ON CONFLICT`, que difieren entre SQLite y Postgres.
pub fn agregar_miembro(db: &Connection, sala_id: i64, usuario_id: i64) -> DbResult<()> {
    if !es_miembro(db, sala_id, usuario_id)? {
        db.execute(
            "INSERT INTO sala_miembros (sala_id, usuario_id) VALUES (?1, ?2)",
            params![sala_id, usuario_id],
        )?;
    }
    Ok(())
}

pub fn salas_de_usuario(db: &Connection, usuario_id: i64) -> DbResult<Vec<Sala>> {
    let mut stmt = db.prepare(
        "SELECT s.id, s.nombre, s.codigo FROM salas s
         JOIN sala_miembros sm ON sm.sala_id = s.id
         WHERE sm.usuario_id = ?1 ORDER BY s.id",
    )?;
    let filas = stmt.query_map(params![usuario_id], |row| {
        Ok(Sala {
            id: row.get(0)?,
            nombre: row.get(1)?,
            codigo: row.get(2)?,
        })
    })?;
    filas.collect()
}

/// Ids de los miembros de una sala (para difundir por WebSocket).
pub fn miembros_ids(db: &Connection, sala_id: i64) -> DbResult<Vec<i64>> {
    let mut stmt = db.prepare("SELECT usuario_id FROM sala_miembros WHERE sala_id = ?1")?;
    let filas = stmt.query_map(params![sala_id], |row| row.get::<_, i64>(0))?;
    filas.collect()
}

/// Miembros de una sala con nombre (para la presencia).
pub fn miembros(db: &Connection, sala_id: i64) -> DbResult<Vec<Usuario>> {
    let mut stmt = db.prepare(
        "SELECT u.id, u.nombre FROM sala_miembros sm
         JOIN usuarios u ON u.id = sm.usuario_id
         WHERE sm.sala_id = ?1 ORDER BY u.nombre",
    )?;
    let filas = stmt.query_map(params![sala_id], |row| {
        Ok(Usuario {
            id: row.get(0)?,
            nombre: row.get(1)?,
        })
    })?;
    filas.collect()
}

// ---------------------------------------------------------------------------
// Mensajes
// ---------------------------------------------------------------------------

fn mensaje_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<Mensaje> {
    Ok(Mensaje {
        id: row.get(0)?,
        sala_id: row.get(1)?,
        autor_id: row.get(2)?,
        autor_nombre: row.get(3)?,
        texto: row.get(4)?,
        archivo_url: row.get(5)?,
        archivo_tipo: row.get(6)?,
        creado_en: row.get(7)?,
    })
}

const SELECT_MENSAJE: &str = "SELECT m.id, m.sala_id, m.autor_id, u.nombre,
                                     m.texto, m.archivo_url, m.archivo_tipo, m.creado_en
                              FROM mensajes m JOIN usuarios u ON u.id = m.autor_id";

/// Inserta un mensaje (texto o archivo) y devuelve el objeto completo.
pub fn insertar_mensaje(
    db: &Connection,
    sala_id: i64,
    autor_id: i64,
    texto: &str,
    archivo_url: Option<&str>,
    archivo_tipo: Option<&str>,
) -> DbResult<Mensaje> {
    db.execute(
        "INSERT INTO mensajes (sala_id, autor_id, texto, archivo_url, archivo_tipo, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![sala_id, autor_id, texto, archivo_url, archivo_tipo, ahora_iso()],
    )?;
    // Recién insertado: la fila existe seguro.
    let mensaje = obtener_mensaje(db, db.last_insert_rowid())?;
    Ok(mensaje.expect("mensaje recién insertado"))
}

pub fn obtener_mensaje(db: &Connection, mensaje_id: i64) -> DbResult<Option<Mensaje>> {
    db.query_row(
        &format!("{SELECT_MENSAJE} WHERE m.id = ?1"),
        params![mensaje_id],
        mensaje_desde_fila,
    )
    .optional()
}

pub fn mensajes_de_sala(db: &Connection, sala_id: i64) -> DbResult<Vec<Mensaje>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_MENSAJE} WHERE m.sala_id = ?1 ORDER BY m.id ASC"
    ))?;
    let filas = stmt.query_map(params![sala_id], mensaje_desde_fila)?;
    filas.collect()
}

// ---------------------------------------------------------------------------
// Eventos
// ---------------------------------------------------------------------------

fn evento_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<Evento> {
    Ok(Evento {
        id: row.get(0)?,
        sala_id: row.get(1)?,
        titulo: row.get(2)?,
        descripcion: row.get(3)?,
        fecha_hora: row.get(4)?,
        creado_por: row.get(5)?,
        creado_en: row.get(6)?,
    })
}

const SELECT_EVENTO: &str = "SELECT id, sala_id, titulo, descripcion, fecha_hora,
                                    creado_por, creado_en
                             FROM eventos";

pub fn insertar_evento(
    db: &Connection,
    sala_id: i64,
    titulo: &str,
    descripcion: &str,
    fecha_hora: &str,
    creado_por: i64,
) -> DbResult<Evento> {
    db.execute(
        "INSERT INTO eventos (sala_id, titulo, descripcion, fecha_hora, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![sala_id, titulo, descripcion, fecha_hora, creado_por, ahora_iso()],
    )?;
    let evento = obtener_evento(db, db.last_insert_rowid())?;
    Ok(evento.expect("evento recién insertado"))
}

pub fn obtener_evento(db: &Connection, evento_id: i64) -> DbResult<Option<Evento>> {
    db.query_row(
        &format!("{SELECT_EVENTO} WHERE id = ?1"),
        params![evento_id],
        evento_desde_fila,
    )
    .optional()
}

pub fn eventos_de_sala(db: &Connection, sala_id: i64) -> DbResult<Vec<Evento>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO} WHERE sala_id = ?1 ORDER BY fecha_hora ASC, id ASC"
    ))?;
    let filas = stmt.query_map(params![sala_id], evento_desde_fila)?;
    filas.collect()
}

pub fn borrar_evento(db: &Connection, evento_id: i64) -> DbResult<()> {
    db.execute("DELETE FROM eventos WHERE id = ?1", params![evento_id])?;
    Ok(())
}

/// Eventos aún sin avisar (para la tarea de recordatorios).
pub fn eventos_sin_avisar(db: &Connection) -> DbResult<Vec<Evento>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO} WHERE avisado = 0 ORDER BY fecha_hora ASC"
    ))?;
    let filas = stmt.query_map([], evento_desde_fila)?;
    filas.collect()
}

pub fn marcar_evento_avisado(db: &Connection, evento_id: i64) -> DbResult<()> {
    db.execute(
        "UPDATE eventos SET avisado = 1 WHERE id = ?1",
        params![evento_id],
    )?;
    Ok(())
}
