//! Capa de datos: TODO el SQL vive en este módulo.
//!
//! Los handlers de `main.rs` nunca escriben SQL; llaman a estas funciones
//! por entidad pasándoles la conexión. Esa es la costura para cambiar de
//! motor sin reescribir la aplicación.
//!
//! ## Modelo E2EE (cifrado extremo a extremo)
//!
//! El servidor NUNCA guarda texto plano de mensajes, archivos ni eventos:
//!
//! - `mensajes` solo guarda metadatos (sala o DM, autor, tipo, archivo,
//!   fecha). El contenido vive en `copias_mensaje`: una fila por
//!   destinatario con su `iv` + `ciphertext` (el cliente cifra una copia
//!   para cada destinatario, incluida una para sí mismo). El servidor no
//!   tiene ninguna clave privada y no puede descifrar nada.
//! - `eventos` igual: metadatos (sala o DM, `fecha_hora`, creador) +
//!   `copias_evento` con el título/descripción cifrados por destinatario.
//!   El servidor solo usa `fecha_hora` para el recordatorio. Un evento
//!   pertenece a una conversación: grupo (`sala_id`) o privada 1 a 1
//!   (`dm_para`), nunca a ambas.
//! - `archivos` guarda en disco un blob cifrado opaco (sin extensión ni
//!   tipo); la clave del archivo, su mime y su nombre real viajan dentro
//!   del plaintext de cada copia del mensaje tipo "archivo". El servidor
//!   no clasifica el blob: foto, vídeo, nota de voz (audio), documento o
//!   cualquier otro archivo son el mismo blob opaco para él.
//! - Mensajes efímeros: `mensajes.expira_en` (ISO 8601 UTC, `NULL` = sin
//!   expiración) es un metadato por mensaje —todas sus copias comparten
//!   la misma expiración— que el servidor sí ve y usa para borrar las
//!   copias (y el blob, si ya no queda ningún mensaje que lo adjunte)
//!   al vencer. El historial y la descarga nunca sirven expirados,
//!   aunque la limpieza física aún no haya pasado.
//! - `usuarios.clave_publica` es la clave pública (JWK en JSON, como
//!   string opaco) que cada cliente publica para que los demás le cifren.
//!   La clave privada nunca sale del dispositivo del usuario.
//!
//! Lo que el servidor sí ve son metadatos: nombres de usuario y de sala,
//! quién es amigo de quién, quién pertenece a qué sala, fechas, tamaños
//! de archivo y claves públicas. Ver `servidor/README.md`.
//!
//! ## Acceso limitado
//!
//! - `usuarios.estado`: "pendiente" | "aprobado" | "rechazado" |
//!   "desactivado". Solo los aprobados usan la app; el registro sin
//!   invitación queda pendiente hasta que un admin lo aprueba.
//! - `usuarios.codigo_publico`: ID compartible único tipo `CF-7K2QX9`
//!   para buscarse y pedirse amistad. Inmutable.
//! - `invitaciones_registro`: códigos de un solo uso que crea el admin;
//!   registrarse con uno válido entra directo como aprobado.
//! - `amistades`: solicitudes entre usuarios ("pendiente" | "aceptada";
//!   rechazar borra la fila, así se puede volver a pedir). Solo los
//!   amigos aceptados pueden DM, llamarse y verse en línea.
//!
//! ## Migración desde el prototipo (pre-despliegue)
//!
//! `crear_esquema` detecta con `PRAGMA table_info` una BD del prototipo:
//!
//! - A `usuarios` le añade las columnas que falten
//!   (`codigo_publico`, `estado`, `es_admin`, `clave_publica`), rellena
//!   un `codigo_publico` único para cada usuario existente, deja a los
//!   usuarios previos como `estado='aprobado'` y, si la columna
//!   `es_admin` es nueva, promueve al primer usuario (menor id) a admin.
//! - Las tablas viejas `mensajes`/`eventos` guardaban texto plano: si se
//!   detectan (columnas `texto`/`archivo_url` o `titulo`/`descripcion`),
//!   se ELIMINAN con su historial en claro y se crean las nuevas
//!   cifradas. Es un proyecto pre-despliegue: ese historial se pierde a
//!   propósito, porque no se puede cifrar retroactivamente sin las
//!   claves de los clientes.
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
//!   subconsultas `EXISTS`, joins y `ORDER BY` comunes. La migración con
//!   `PRAGMA table_info` / `ALTER TABLE` es específica de SQLite y
//!   desaparecería (en Postgres se usaría una herramienta de migraciones).
//! - Esquema: `INTEGER PRIMARY KEY AUTOINCREMENT` -> `BIGINT GENERATED
//!   ALWAYS AS IDENTITY` (o `BIGSERIAL`); `es_admin`/`avisado`
//!   `INTEGER 0/1` -> `BOOLEAN`; para unicidad de nombre sin distinguir
//!   mayúsculas, índice único sobre `LOWER(nombre)`.
//! - Ids generados: `last_insert_rowid()` -> cláusula `RETURNING id` en
//!   el `INSERT`. Ya está encapsulado dentro de cada función `crear_*` /
//!   `insertar_*`, así que fuera de aquí nadie lo nota.
//! - `EXISTS(...)` en SQLite devuelve 0/1 y rusqlite lo mapea a `bool`;
//!   en Postgres devuelve `boolean` directamente: mismo código de uso.
//! - La cadena de conexión vendría de `DATABASE_URL` (Render la inyecta)
//!   en vez de `DATABASE_PATH`.

use chrono::{SecondsFormat, Utc};
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

/// Error de la capa de datos. Al migrar a Postgres sería `sqlx::Error`;
/// `main.rs` solo lo convierte a respuesta 500, sin mirar su interior.
pub type DbError = rusqlite::Error;
pub type DbResult<T> = Result<T, DbError>;

/// Alfabeto sin caracteres ambiguos (0/O, 1/I/L) para códigos legibles.
pub const ALFABETO_CODIGO: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Código aleatorio de `longitud` caracteres del alfabeto sin ambiguos.
pub fn generar_codigo_aleatorio(longitud: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..longitud)
        .map(|_| ALFABETO_CODIGO[rng.gen_range(0..ALFABETO_CODIGO.len())] as char)
        .collect()
}

fn ahora_iso() -> String {
    Utc::now().to_rfc3339()
}

/// Ahora en UTC con formato canónico fijo (`2026-12-30T20:00:00.000Z`).
/// `expira_en` se guarda siempre así (ver `main.rs`), de modo que
/// comparar expiraciones como texto en SQL coincide con compararlas
/// como instantes: mismo ancho, misma zona, milisegundos siempre.
fn ahora_iso_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

// ---------------------------------------------------------------------------
// Entidades (también son el formato JSON de la API)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct Usuario {
    pub id: i64,
    pub nombre: String,
    /// ID público compartible, tipo `CF-7K2QX9`. Único e inmutable.
    pub codigo_publico: String,
    /// "pendiente" | "aprobado" | "rechazado" | "desactivado"
    pub estado: String,
    pub es_admin: bool,
    /// JWK en JSON como string opaco; `null` si aún no la publica.
    pub clave_publica: Option<String>,
    /// ¿Tiene foto de perfil? La foto en sí nunca viaja en este JSON:
    /// se baja aparte en `GET /api/usuarios/{id}/foto` (solo uno mismo
    /// o amigos aceptados).
    pub tiene_foto: bool,
}

#[derive(Serialize, Clone)]
pub struct Sala {
    pub id: i64,
    pub nombre: String,
    pub codigo: String,
}

/// Una copia cifrada para un destinatario concreto. Es lo que el cliente
/// manda en el array `copias` y lo que se guarda tal cual: el servidor no
/// puede descifrar `ciphertext` ni necesita saber qué contiene.
#[derive(Deserialize, Clone)]
pub struct CopiaEntrada {
    pub destinatario_id: i64,
    pub iv: String,
    pub ciphertext: String,
}

/// Mensaje cifrado tal como lo ve UN destinatario: lleva SU copia
/// (`iv`/`ciphertext`), nunca la de otro. En DM, `dm_con` es el id del
/// otro usuario desde el punto de vista de quien lo recibe; en sala es
/// `null` y manda `sala_id`.
#[derive(Serialize, Clone)]
pub struct MensajeCifrado {
    pub id: i64,
    pub sala_id: Option<i64>,
    pub dm_con: Option<i64>,
    pub autor_id: i64,
    pub autor_nombre: String,
    /// "texto" | "archivo"
    pub tipo: String,
    pub archivo_id: Option<i64>,
    pub iv: String,
    pub ciphertext: String,
    pub creado_en: String,
    /// Mensaje efímero: instante UTC (ISO 8601) en que el servidor lo
    /// borra; `null` si no expira. Viaja también por WS para que el
    /// cliente lo oculte a tiempo sin esperar al aviso de borrado.
    pub expira_en: Option<String>,
    /// Estado de entrega/lectura agregado, SOLO en la vista del autor
    /// ("enviado" | "entregado" | "leido"); `null` para los demás, para
    /// no filtrar quién leyó qué a quien no envió el mensaje. En grupo
    /// es "entregado"/"leido" cuando TODOS los demás lo recibieron/
    /// leyeron; los conteos permiten mostrar el avance (2/3).
    pub estado: Option<String>,
    /// Otros destinatarios (sin contar al autor) que ya lo recibieron.
    pub entregados: i64,
    /// Otros destinatarios que ya lo leyeron.
    pub leidos: i64,
    /// Total de otros destinatarios (0 en el chat consigo mismo).
    pub destinatarios: i64,
}

/// Estado agregado de un mensaje para avisar a su autor por WS.
#[derive(Serialize, Clone)]
pub struct EstadoMensaje {
    pub mensaje_id: i64,
    pub autor_id: i64,
    pub estado: String,
    pub entregados: i64,
    pub leidos: i64,
    pub destinatarios: i64,
}

/// Un mensaje expirado recién borrado por la limpieza (uso interno:
/// `main.rs` borra el blob `nombre_disco` si viene con valor y avisa
/// por WS a cada destinatario que tenía copia).
#[derive(Clone)]
pub struct MensajeExpirado {
    pub id: i64,
    pub sala_id: Option<i64>,
    pub dm_para: Option<i64>,
    pub autor_id: i64,
    /// Destinatarios que tenían copia (a quienes avisar del borrado).
    pub destinatarios: Vec<i64>,
    /// Blob a borrar de disco; `None` si no había archivo o si otro
    /// mensaje aún no expirado sigue adjuntando el mismo archivo.
    pub nombre_disco: Option<String>,
    pub expira_en: String,
}

/// Evento cifrado tal como lo ve UN destinatario (su copia). El servidor
/// solo conoce `fecha_hora` y la conversación; título/descripción van
/// cifrados. En grupo manda `sala_id` y `dm_con` es null; en DM,
/// `sala_id` es null y `dm_con` es el otro usuario para quien lo recibe.
#[derive(Serialize, Clone)]
pub struct EventoCifrado {
    pub id: i64,
    pub sala_id: Option<i64>,
    pub dm_con: Option<i64>,
    pub fecha_hora: String,
    pub creado_por: i64,
    pub creado_en: String,
    pub iv: String,
    pub ciphertext: String,
}

/// Metadatos de un evento sin copia (uso interno: borrado y recordatorios).
#[derive(Clone)]
pub struct EventoBase {
    pub id: i64,
    pub sala_id: Option<i64>,
    pub dm_para: Option<i64>,
    pub fecha_hora: String,
    pub creado_por: i64,
    pub creado_en: String,
}

/// Una conversación en la lista propia del usuario (uso interno:
/// `main.rs` añade `en_linea` en los DM y serializa). En DM, `id` es el
/// usuario_id del amigo y `codigo` es null; en grupo, `id` es el
/// sala_id. El `codigo_publico` CF del amigo NO viaja aquí: nadie debe
/// ver el ID de otro si esa persona no se lo compartió.
#[derive(Clone)]
pub struct Conversacion {
    /// "dm" | "grupo"
    pub tipo: String,
    pub id: i64,
    pub nombre: String,
    pub codigo: Option<String>,
    /// Solo DM: si el amigo tiene foto de perfil (en grupo, false).
    pub tiene_foto: bool,
    pub ultimo_mensaje_en: Option<String>,
}

/// Metadatos de un archivo cifrado (uso interno; el blob en disco es
/// ciphertext opaco y `nombre_disco` es aleatorio, sin extensión útil).
/// Algunos campos aún no se leen: quedan para administración/limpieza.
#[derive(Clone)]
#[allow(dead_code)]
pub struct Archivo {
    pub id: i64,
    pub autor_id: i64,
    pub sala_id: Option<i64>,
    pub dm_para: Option<i64>,
    pub nombre_disco: String,
    pub tamano: i64,
    pub creado_en: String,
}

/// Solicitud de amistad tal como se lista en `GET /api/amigos`.
#[derive(Serialize, Clone)]
pub struct SolicitudConUsuario {
    pub solicitud_id: i64,
    pub usuario: Usuario,
}

/// Fila de `amistades` (uso interno).
#[derive(Clone)]
pub struct Amistad {
    pub id: i64,
    pub solicitante_id: i64,
    pub destinatario_id: i64,
    /// "pendiente" | "aceptada"
    pub estado: String,
}

// ---------------------------------------------------------------------------
// Esquema y migración
// ---------------------------------------------------------------------------

/// Columnas de una tabla según `PRAGMA table_info`; vacío si no existe.
/// `tabla` siempre es un literal interno, nunca entrada del usuario.
fn columnas_tabla(db: &Connection, tabla: &str) -> DbResult<Vec<String>> {
    let mut stmt = db.prepare(&format!("PRAGMA table_info({tabla})"))?;
    let filas = stmt.query_map([], |row| row.get::<_, String>(1))?;
    filas.collect()
}

pub fn crear_esquema(db: &Connection) -> DbResult<()> {
    db.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS usuarios (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre         TEXT NOT NULL UNIQUE,
            clave_hash     TEXT NOT NULL,
            codigo_publico TEXT,
            estado         TEXT NOT NULL DEFAULT 'pendiente',
            es_admin       INTEGER NOT NULL DEFAULT 0,
            clave_publica  TEXT,
            foto_perfil    BLOB,
            creado_en      TEXT NOT NULL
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
        ",
    )?;

    // --- Migración de `usuarios` del prototipo: añadir columnas que falten.
    let columnas = columnas_tabla(db, "usuarios")?;
    let tiene = |columna: &str| columnas.iter().any(|c| c == columna);
    let es_admin_es_nueva = !tiene("es_admin");
    if !tiene("codigo_publico") {
        db.execute_batch("ALTER TABLE usuarios ADD COLUMN codigo_publico TEXT")?;
    }
    if !tiene("estado") {
        // Los usuarios previos al control de acceso quedan aprobados.
        db.execute_batch(
            "ALTER TABLE usuarios ADD COLUMN estado TEXT NOT NULL DEFAULT 'aprobado'",
        )?;
    }
    if es_admin_es_nueva {
        db.execute_batch(
            "ALTER TABLE usuarios ADD COLUMN es_admin INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    if !tiene("clave_publica") {
        db.execute_batch("ALTER TABLE usuarios ADD COLUMN clave_publica TEXT")?;
    }
    if !tiene("foto_perfil") {
        // Foto de perfil (JPEG ya reducido por el cliente). Migración
        // aditiva: las BD existentes ganan la columna en NULL y nadie
        // pierde su cuenta. OJO: a diferencia de los mensajes, la foto
        // NO va cifrada E2EE; el servidor la almacena y solo la sirve
        // al propio usuario y a sus amigos aceptados.
        db.execute_batch("ALTER TABLE usuarios ADD COLUMN foto_perfil BLOB")?;
    }
    // Rellenos defensivos por si una migración anterior quedó a medias.
    db.execute_batch(
        "
        UPDATE usuarios SET estado = 'aprobado'
         WHERE estado IS NULL OR estado = '';
        UPDATE usuarios SET es_admin = 0 WHERE es_admin IS NULL;
        ",
    )?;

    // codigo_publico único para cada usuario existente que no tenga.
    let sin_codigo: Vec<i64> = {
        let mut stmt = db.prepare(
            "SELECT id FROM usuarios
              WHERE codigo_publico IS NULL OR codigo_publico = ''",
        )?;
        let filas = stmt.query_map([], |row| row.get::<_, i64>(0))?;
        filas.collect::<DbResult<Vec<i64>>>()?
    };
    for usuario_id in sin_codigo {
        let codigo = generar_codigo_publico_unico(db)?;
        db.execute(
            "UPDATE usuarios SET codigo_publico = ?1 WHERE id = ?2",
            params![codigo, usuario_id],
        )?;
    }

    // Si venimos del prototipo (columna es_admin recién creada) y ya había
    // usuarios, el primero queda admin+aprobado: alguien tiene que poder
    // aprobar/invitar, y en el prototipo todos entraban sin control.
    if es_admin_es_nueva {
        db.execute_batch(
            "UPDATE usuarios SET es_admin = 1, estado = 'aprobado'
              WHERE id = (SELECT MIN(id) FROM usuarios)",
        )?;
    }

    // --- Tablas viejas en texto plano: se eliminan (ver cabecera del módulo).
    let columnas_mensajes = columnas_tabla(db, "mensajes")?;
    let mensajes_es_vieja = !columnas_mensajes.is_empty()
        && (columnas_mensajes.iter().any(|c| {
            c == "texto" || c == "archivo_url" || c == "archivo_tipo"
        }) || !columnas_mensajes.iter().any(|c| c == "tipo")
            || !columnas_mensajes.iter().any(|c| c == "dm_para"));
    if mensajes_es_vieja {
        // copias_mensaje/archivos solo existen junto a la tabla nueva; si
        // la de mensajes es la vieja, cualquier resto es huérfano.
        db.execute_batch(
            "
            DROP TABLE IF EXISTS copias_mensaje;
            DROP TABLE IF EXISTS mensajes;
            DROP TABLE IF EXISTS archivos;
            ",
        )?;
    }
    let columnas_eventos = columnas_tabla(db, "eventos")?;
    let eventos_es_vieja = !columnas_eventos.is_empty()
        && (columnas_eventos
            .iter()
            .any(|c| c == "titulo" || c == "descripcion")
            || !columnas_eventos.iter().any(|c| c == "dm_para"));
    if eventos_es_vieja {
        db.execute_batch(
            "
            DROP TABLE IF EXISTS copias_evento;
            DROP TABLE IF EXISTS eventos;
            ",
        )?;
    }

    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS invitaciones_registro (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            codigo     TEXT NOT NULL UNIQUE,
            creada_por INTEGER NOT NULL REFERENCES usuarios(id),
            usado_por  INTEGER REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL,
            usado_en   TEXT
        );

        CREATE TABLE IF NOT EXISTS amistades (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            solicitante_id  INTEGER NOT NULL REFERENCES usuarios(id),
            destinatario_id INTEGER NOT NULL REFERENCES usuarios(id),
            estado          TEXT NOT NULL DEFAULT 'pendiente',
            creado_en       TEXT NOT NULL,
            UNIQUE (solicitante_id, destinatario_id)
        );

        CREATE TABLE IF NOT EXISTS archivos (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            autor_id     INTEGER NOT NULL REFERENCES usuarios(id),
            sala_id      INTEGER REFERENCES salas(id),
            dm_para      INTEGER REFERENCES usuarios(id),
            nombre_disco TEXT NOT NULL UNIQUE,
            tamano       INTEGER NOT NULL,
            creado_en    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mensajes (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            sala_id    INTEGER REFERENCES salas(id),
            dm_para    INTEGER REFERENCES usuarios(id),
            autor_id   INTEGER NOT NULL REFERENCES usuarios(id),
            tipo       TEXT NOT NULL,
            archivo_id INTEGER REFERENCES archivos(id),
            creado_en  TEXT NOT NULL,
            expira_en  TEXT
        );

        CREATE TABLE IF NOT EXISTS copias_mensaje (
            mensaje_id      INTEGER NOT NULL REFERENCES mensajes(id) ON DELETE CASCADE,
            destinatario_id INTEGER NOT NULL REFERENCES usuarios(id),
            iv              TEXT NOT NULL,
            ciphertext      TEXT NOT NULL,
            entregado_en    TEXT,
            leido_en        TEXT,
            PRIMARY KEY (mensaje_id, destinatario_id)
        );

        CREATE TABLE IF NOT EXISTS permisos_descarga (
            usuario_id       INTEGER NOT NULL REFERENCES usuarios(id),
            conversacion     TEXT NOT NULL,
            permitir         INTEGER NOT NULL DEFAULT 0,
            actualizado_en   TEXT NOT NULL,
            PRIMARY KEY (usuario_id, conversacion)
        );

        CREATE TABLE IF NOT EXISTS eventos (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            sala_id    INTEGER REFERENCES salas(id),
            dm_para    INTEGER REFERENCES usuarios(id),
            fecha_hora TEXT NOT NULL,
            creado_por INTEGER NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL,
            avisado    INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS copias_evento (
            evento_id       INTEGER NOT NULL REFERENCES eventos(id) ON DELETE CASCADE,
            destinatario_id INTEGER NOT NULL REFERENCES usuarios(id),
            iv              TEXT NOT NULL,
            ciphertext      TEXT NOT NULL,
            PRIMARY KEY (evento_id, destinatario_id)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_usuarios_codigo_publico
            ON usuarios(codigo_publico);
        CREATE INDEX IF NOT EXISTS idx_sesiones_usuario ON sesiones(usuario_id);
        CREATE INDEX IF NOT EXISTS idx_miembros_usuario ON sala_miembros(usuario_id);
        CREATE INDEX IF NOT EXISTS idx_amistades_solicitante
            ON amistades(solicitante_id, estado);
        CREATE INDEX IF NOT EXISTS idx_amistades_destinatario
            ON amistades(destinatario_id, estado);
        CREATE INDEX IF NOT EXISTS idx_mensajes_sala ON mensajes(sala_id, id);
        CREATE INDEX IF NOT EXISTS idx_mensajes_dm
            ON mensajes(autor_id, dm_para, id);
        CREATE INDEX IF NOT EXISTS idx_copias_mensaje_destinatario
            ON copias_mensaje(destinatario_id);
        CREATE INDEX IF NOT EXISTS idx_eventos_sala ON eventos(sala_id, fecha_hora);
        CREATE INDEX IF NOT EXISTS idx_copias_evento_destinatario
            ON copias_evento(destinatario_id);
        ",
    )?;

    // --- Mensajes efímeros: migración aditiva de `mensajes.expira_en`.
    // Una BD ya en uso (p. ej. la de Render) gana la columna en NULL:
    // los mensajes existentes simplemente no expiran y nadie pierde
    // historial. El índice va después de la columna, no en el lote
    // anterior, porque en una BD vieja la columna aún no existía ahí.
    let columnas_mensajes = columnas_tabla(db, "mensajes")?;
    if !columnas_mensajes.iter().any(|c| c == "expira_en") {
        db.execute_batch("ALTER TABLE mensajes ADD COLUMN expira_en TEXT")?;
    }
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_mensajes_expira_en
             ON mensajes(expira_en)",
    )?;

    // --- Estados del mensaje: migración aditiva en copias_mensaje.
    // BD existente: las copias viejas quedan NULL (sin entregar/leer
    // registrados); se marcan al servir historial o abrir la
    // conversación, sin perder nada.
    let columnas_copias = columnas_tabla(db, "copias_mensaje")?;
    if !columnas_copias.iter().any(|c| c == "entregado_en") {
        db.execute_batch(
            "ALTER TABLE copias_mensaje ADD COLUMN entregado_en TEXT")?;
    }
    if !columnas_copias.iter().any(|c| c == "leido_en") {
        db.execute_batch(
            "ALTER TABLE copias_mensaje ADD COLUMN leido_en TEXT")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Usuarios y sesiones
// ---------------------------------------------------------------------------

/// Columnas de `Usuario` en orden fijo; `usuario_desde_fila` las lee así.
/// Las consultas que unen con otras tablas deben anteponer el alias a cada
/// columna conservando este orden (ver `amigos_de`).
const COLUMNAS_USUARIO: &str =
    "id, nombre, codigo_publico, estado, es_admin, clave_publica, \
     (foto_perfil IS NOT NULL)";

fn usuario_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<Usuario> {
    Ok(Usuario {
        id: row.get(0)?,
        nombre: row.get(1)?,
        // Tras la migración siempre hay código; el defecto solo protege
        // ante una BD tocada a mano.
        codigo_publico: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        estado: row.get(3)?,
        es_admin: row.get::<_, i64>(4)? != 0,
        clave_publica: row.get(5)?,
        tiene_foto: row.get::<_, i64>(6)? != 0,
    })
}

/// ¿Ya hay un usuario con ese nombre? (sin distinguir mayúsculas)
pub fn nombre_en_uso(db: &Connection, nombre: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE LOWER(nombre) = LOWER(?1))",
        params![nombre],
        |row| row.get::<_, bool>(0),
    )
}

pub fn contar_usuarios(db: &Connection) -> DbResult<i64> {
    db.query_row("SELECT COUNT(*) FROM usuarios", [], |row| row.get(0))
}

pub fn codigo_publico_en_uso(db: &Connection, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE codigo_publico = ?1)",
        params![codigo],
        |row| row.get::<_, bool>(0),
    )
}

/// Genera un `codigo_publico` tipo `CF-7K2QX9` que no esté en uso.
pub fn generar_codigo_publico_unico(db: &Connection) -> DbResult<String> {
    loop {
        let codigo = format!("CF-{}", generar_codigo_aleatorio(6));
        if !codigo_publico_en_uso(db, &codigo)? {
            return Ok(codigo);
        }
    }
}

pub fn crear_usuario(
    db: &Connection,
    nombre: &str,
    clave_hash: &str,
    codigo_publico: &str,
    estado: &str,
    es_admin: bool,
) -> DbResult<Usuario> {
    db.execute(
        "INSERT INTO usuarios
             (nombre, clave_hash, codigo_publico, estado, es_admin, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            nombre,
            clave_hash,
            codigo_publico,
            estado,
            es_admin as i64,
            ahora_iso()
        ],
    )?;
    let usuario = usuario_por_id(db, db.last_insert_rowid())?;
    Ok(usuario.expect("usuario recién creado"))
}

/// Usuario y hash de su clave, para verificar el login.
/// Busca sin distinguir mayúsculas.
pub fn buscar_credenciales(
    db: &Connection,
    nombre: &str,
) -> DbResult<Option<(Usuario, String)>> {
    db.query_row(
        &format!(
            "SELECT {COLUMNAS_USUARIO}, clave_hash FROM usuarios
             WHERE LOWER(nombre) = LOWER(?1)"
        ),
        params![nombre],
        |row| Ok((usuario_desde_fila(row)?, row.get::<_, String>(7)?)),
    )
    .optional()
}

pub fn usuario_por_id(db: &Connection, usuario_id: i64) -> DbResult<Option<Usuario>> {
    db.query_row(
        &format!("SELECT {COLUMNAS_USUARIO} FROM usuarios WHERE id = ?1"),
        params![usuario_id],
        usuario_desde_fila,
    )
    .optional()
}

/// Busca por `codigo_publico` exacto (sin distinguir mayúsculas: el
/// código se genera en mayúsculas, pero el usuario puede teclearlo en
/// minúsculas al compartirlo).
pub fn usuario_por_codigo_publico(
    db: &Connection,
    codigo: &str,
) -> DbResult<Option<Usuario>> {
    db.query_row(
        &format!(
            "SELECT {COLUMNAS_USUARIO} FROM usuarios
             WHERE UPPER(codigo_publico) = UPPER(?1)"
        ),
        params![codigo],
        usuario_desde_fila,
    )
    .optional()
}

/// Todos los usuarios (panel del admin), en orden de registro.
pub fn listar_usuarios(db: &Connection) -> DbResult<Vec<Usuario>> {
    let mut stmt = db.prepare(&format!(
        "SELECT {COLUMNAS_USUARIO} FROM usuarios ORDER BY id ASC"
    ))?;
    let filas = stmt.query_map([], usuario_desde_fila)?;
    filas.collect()
}

/// Cambia el estado y devuelve el usuario actualizado (`None` si no existe).
pub fn actualizar_estado(
    db: &Connection,
    usuario_id: i64,
    estado: &str,
) -> DbResult<Option<Usuario>> {
    let cambios = db.execute(
        "UPDATE usuarios SET estado = ?1 WHERE id = ?2",
        params![estado, usuario_id],
    )?;
    if cambios == 0 {
        return Ok(None);
    }
    usuario_por_id(db, usuario_id)
}

pub fn actualizar_clave_publica(
    db: &Connection,
    usuario_id: i64,
    clave_publica: &str,
) -> DbResult<Option<Usuario>> {
    let cambios = db.execute(
        "UPDATE usuarios SET clave_publica = ?1 WHERE id = ?2",
        params![clave_publica, usuario_id],
    )?;
    if cambios == 0 {
        return Ok(None);
    }
    usuario_por_id(db, usuario_id)
}

/// Guarda (o reemplaza) la foto de perfil: JPEG ya reducido por el
/// cliente. `main.rs` valida tamaño y cabecera JPEG antes de llamar.
pub fn guardar_foto_perfil(
    db: &Connection,
    usuario_id: i64,
    foto_jpeg: &[u8],
) -> DbResult<Option<Usuario>> {
    let cambios = db.execute(
        "UPDATE usuarios SET foto_perfil = ?1 WHERE id = ?2",
        params![foto_jpeg, usuario_id],
    )?;
    if cambios == 0 {
        return Ok(None);
    }
    usuario_por_id(db, usuario_id)
}

/// Quita la foto de perfil (vuelve al avatar de iniciales).
pub fn borrar_foto_perfil(db: &Connection, usuario_id: i64) -> DbResult<Option<Usuario>> {
    let cambios = db.execute(
        "UPDATE usuarios SET foto_perfil = NULL WHERE id = ?1",
        params![usuario_id],
    )?;
    if cambios == 0 {
        return Ok(None);
    }
    usuario_por_id(db, usuario_id)
}

/// Bytes JPEG de la foto de perfil, si tiene. La autorización (uno mismo
/// o amigo aceptado) la comprueba `main.rs` antes de servirla.
pub fn obtener_foto_perfil(db: &Connection, usuario_id: i64) -> DbResult<Option<Vec<u8>>> {
    let foto: Option<Option<Vec<u8>>> = db
        .query_row(
            "SELECT foto_perfil FROM usuarios WHERE id = ?1",
            params![usuario_id],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?;
    Ok(foto.flatten())
}

/// Promueve a admin+aprobado al usuario con ese nombre (sin distinguir
/// mayúsculas). Para el arranque con `ADMIN_USUARIO`. Devuelve si existía.
pub fn promover_admin_por_nombre(db: &Connection, nombre: &str) -> DbResult<bool> {
    let cambios = db.execute(
        "UPDATE usuarios SET es_admin = 1, estado = 'aprobado'
          WHERE LOWER(nombre) = LOWER(?1)",
        params![nombre],
    )?;
    Ok(cambios > 0)
}

/// Crea o actualiza el admin definido por entorno (`ADMIN_USUARIO` +
/// `ADMIN_CLAVE`): si el nombre ya existe, le pone el hash dado y lo
/// deja admin+aprobado; si no, lo crea así con un código CF nuevo.
/// Idempotente: se llama en cada arranque, así la cuenta sobrevive al
/// disco efímero de Render sin tener que registrarla a mano.
/// Devuelve `true` si lo creó, `false` si ya existía.
pub fn asegurar_admin_env(
    db: &Connection,
    nombre: &str,
    clave_hash: &str,
) -> DbResult<bool> {
    let cambios = db.execute(
        "UPDATE usuarios
            SET clave_hash = ?1, es_admin = 1, estado = 'aprobado'
          WHERE LOWER(nombre) = LOWER(?2)",
        params![clave_hash, nombre],
    )?;
    if cambios > 0 {
        return Ok(false);
    }
    let codigo_publico = generar_codigo_publico_unico(db)?;
    crear_usuario(db, nombre, clave_hash, &codigo_publico, "aprobado", true)?;
    Ok(true)
}

pub fn crear_sesion(db: &Connection, usuario_id: i64, token: &str) -> DbResult<()> {
    db.execute(
        "INSERT INTO sesiones (token, usuario_id, creado_en) VALUES (?1, ?2, ?3)",
        params![token, usuario_id, ahora_iso()],
    )?;
    Ok(())
}

/// Borra todas las sesiones de un usuario (al desactivarlo/rechazarlo:
/// sus tokens dejan de valer al instante).
pub fn borrar_sesiones_de_usuario(db: &Connection, usuario_id: i64) -> DbResult<()> {
    db.execute(
        "DELETE FROM sesiones WHERE usuario_id = ?1",
        params![usuario_id],
    )?;
    Ok(())
}

pub fn usuario_por_token(db: &Connection, token: &str) -> DbResult<Option<Usuario>> {
    db.query_row(
        "SELECT u.id, u.nombre, u.codigo_publico, u.estado, u.es_admin,
                u.clave_publica, (u.foto_perfil IS NOT NULL)
           FROM sesiones s
           JOIN usuarios u ON u.id = s.usuario_id
          WHERE s.token = ?1",
        params![token],
        usuario_desde_fila,
    )
    .optional()
}

// ---------------------------------------------------------------------------
// Invitaciones de registro (un solo uso, las crea el admin)
// ---------------------------------------------------------------------------

/// ¿Existe ya ese código de invitación (usado o no)? Para generar únicos.
pub fn invitacion_codigo_existe(db: &Connection, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM invitaciones_registro WHERE codigo = ?1)",
        params![codigo],
        |row| row.get::<_, bool>(0),
    )
}

/// ¿El código existe y aún no se ha usado?
pub fn invitacion_disponible(db: &Connection, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM invitaciones_registro
                        WHERE codigo = ?1 AND usado_por IS NULL)",
        params![codigo],
        |row| row.get::<_, bool>(0),
    )
}

pub fn crear_invitacion(
    db: &Connection,
    codigo: &str,
    creada_por: i64,
) -> DbResult<()> {
    db.execute(
        "INSERT INTO invitaciones_registro (codigo, creada_por, creado_en)
         VALUES (?1, ?2, ?3)",
        params![codigo, creada_por, ahora_iso()],
    )?;
    Ok(())
}

/// Marca la invitación como usada por ese usuario. Solo tiene efecto si
/// seguía sin usar; devuelve si la marcó (un solo uso de verdad).
pub fn marcar_invitacion_usada(
    db: &Connection,
    codigo: &str,
    usado_por: i64,
) -> DbResult<bool> {
    let cambios = db.execute(
        "UPDATE invitaciones_registro SET usado_por = ?1, usado_en = ?2
          WHERE codigo = ?3 AND usado_por IS NULL",
        params![usado_por, ahora_iso(), codigo],
    )?;
    Ok(cambios > 0)
}

// ---------------------------------------------------------------------------
// Amistades
// ---------------------------------------------------------------------------

fn amistad_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<Amistad> {
    Ok(Amistad {
        id: row.get(0)?,
        solicitante_id: row.get(1)?,
        destinatario_id: row.get(2)?,
        estado: row.get(3)?,
    })
}

const SELECT_AMISTAD: &str =
    "SELECT id, solicitante_id, destinatario_id, estado FROM amistades";

/// Relación entre dos usuarios en cualquier dirección, si la hay.
/// Como máximo hay una fila por pareja: la lógica de `main.rs` lo
/// garantiza comprobando ambas direcciones antes de insertar.
pub fn amistad_entre(db: &Connection, a: i64, b: i64) -> DbResult<Option<Amistad>> {
    db.query_row(
        &format!(
            "{SELECT_AMISTAD}
              WHERE (solicitante_id = ?1 AND destinatario_id = ?2)
                 OR (solicitante_id = ?2 AND destinatario_id = ?1)"
        ),
        params![a, b],
        amistad_desde_fila,
    )
    .optional()
}

pub fn son_amigos(db: &Connection, a: i64, b: i64) -> DbResult<bool> {
    if a == b {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM amistades
                        WHERE estado = 'aceptada'
                          AND ((solicitante_id = ?1 AND destinatario_id = ?2)
                            OR (solicitante_id = ?2 AND destinatario_id = ?1)))",
        params![a, b],
        |row| row.get::<_, bool>(0),
    )
}

pub fn crear_solicitud_amistad(
    db: &Connection,
    solicitante_id: i64,
    destinatario_id: i64,
) -> DbResult<i64> {
    db.execute(
        "INSERT INTO amistades (solicitante_id, destinatario_id, estado, creado_en)
         VALUES (?1, ?2, 'pendiente', ?3)",
        params![solicitante_id, destinatario_id, ahora_iso()],
    )?;
    Ok(db.last_insert_rowid())
}

pub fn solicitud_por_id(db: &Connection, solicitud_id: i64) -> DbResult<Option<Amistad>> {
    db.query_row(
        &format!("{SELECT_AMISTAD} WHERE id = ?1"),
        params![solicitud_id],
        amistad_desde_fila,
    )
    .optional()
}

pub fn aceptar_solicitud(db: &Connection, solicitud_id: i64) -> DbResult<()> {
    db.execute(
        "UPDATE amistades SET estado = 'aceptada' WHERE id = ?1",
        params![solicitud_id],
    )?;
    Ok(())
}

pub fn borrar_solicitud(db: &Connection, solicitud_id: i64) -> DbResult<()> {
    db.execute("DELETE FROM amistades WHERE id = ?1", params![solicitud_id])?;
    Ok(())
}

/// Borra la relación entre dos usuarios (amistad o solicitud pendiente).
/// Devuelve si había algo que borrar.
pub fn borrar_amistad_entre(db: &Connection, a: i64, b: i64) -> DbResult<bool> {
    let cambios = db.execute(
        "DELETE FROM amistades
          WHERE (solicitante_id = ?1 AND destinatario_id = ?2)
             OR (solicitante_id = ?2 AND destinatario_id = ?1)",
        params![a, b],
    )?;
    Ok(cambios > 0)
}

/// Amigos aceptados de un usuario (con su clave pública, para cifrarles).
pub fn amigos_de(db: &Connection, usuario_id: i64) -> DbResult<Vec<Usuario>> {
    let mut stmt = db.prepare(
        "SELECT u.id, u.nombre, u.codigo_publico, u.estado, u.es_admin,
                u.clave_publica, (u.foto_perfil IS NOT NULL)
           FROM amistades am
           JOIN usuarios u
             ON u.id = CASE WHEN am.solicitante_id = ?1
                            THEN am.destinatario_id
                            ELSE am.solicitante_id END
          WHERE am.estado = 'aceptada'
            AND (am.solicitante_id = ?1 OR am.destinatario_id = ?1)
          ORDER BY u.nombre ASC",
    )?;
    let filas = stmt.query_map(params![usuario_id], usuario_desde_fila)?;
    filas.collect()
}

/// Ids de los amigos aceptados (presencia: solo ellos ven si estás en línea).
pub fn ids_amigos(db: &Connection, usuario_id: i64) -> DbResult<Vec<i64>> {
    let mut stmt = db.prepare(
        "SELECT CASE WHEN solicitante_id = ?1 THEN destinatario_id
                     ELSE solicitante_id END
           FROM amistades
          WHERE estado = 'aceptada'
            AND (solicitante_id = ?1 OR destinatario_id = ?1)",
    )?;
    let filas = stmt.query_map(params![usuario_id], |row| row.get::<_, i64>(0))?;
    filas.collect()
}

fn solicitudes_con_usuario(
    db: &Connection,
    usuario_id: i64,
    recibidas: bool,
) -> DbResult<Vec<SolicitudConUsuario>> {
    // En las recibidas el "otro" es el solicitante; en las enviadas, el
    // destinatario. Los dos SQL son fijos: nada de interpolar entrada.
    let sql = if recibidas {
        "SELECT am.id, u.id, u.nombre, u.codigo_publico, u.estado,
                u.es_admin, u.clave_publica, (u.foto_perfil IS NOT NULL)
           FROM amistades am
           JOIN usuarios u ON u.id = am.solicitante_id
          WHERE am.estado = 'pendiente' AND am.destinatario_id = ?1
          ORDER BY am.id ASC"
    } else {
        "SELECT am.id, u.id, u.nombre, u.codigo_publico, u.estado,
                u.es_admin, u.clave_publica, (u.foto_perfil IS NOT NULL)
           FROM amistades am
           JOIN usuarios u ON u.id = am.destinatario_id
          WHERE am.estado = 'pendiente' AND am.solicitante_id = ?1
          ORDER BY am.id ASC"
    };
    let mut stmt = db.prepare(sql)?;
    let filas = stmt.query_map(params![usuario_id], |row| {
        Ok(SolicitudConUsuario {
            solicitud_id: row.get(0)?,
            usuario: Usuario {
                id: row.get(1)?,
                nombre: row.get(2)?,
                codigo_publico: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                estado: row.get(4)?,
                es_admin: row.get::<_, i64>(5)? != 0,
                clave_publica: row.get(6)?,
                tiene_foto: row.get::<_, i64>(7)? != 0,
            },
        })
    })?;
    filas.collect()
}

/// Solicitudes pendientes que le han llegado a un usuario.
pub fn solicitudes_recibidas(
    db: &Connection,
    usuario_id: i64,
) -> DbResult<Vec<SolicitudConUsuario>> {
    solicitudes_con_usuario(db, usuario_id, true)
}

/// Solicitudes pendientes que un usuario ha enviado.
pub fn solicitudes_enviadas(
    db: &Connection,
    usuario_id: i64,
) -> DbResult<Vec<SolicitudConUsuario>> {
    solicitudes_con_usuario(db, usuario_id, false)
}

// ---------------------------------------------------------------------------
// Salas y miembros
// ---------------------------------------------------------------------------

pub fn codigo_sala_en_uso(db: &Connection, codigo: &str) -> DbResult<bool> {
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
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO salas (nombre, codigo, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4)",
        params![nombre, codigo, creado_por, ahora_iso()],
    )?;
    let sala = Sala {
        id: tx.last_insert_rowid(),
        nombre: nombre.to_owned(),
        codigo: codigo.to_owned(),
    };
    agregar_miembro(&tx, sala.id, creado_por)?;
    tx.commit()?;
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

/// Ids de los miembros actuales de una sala. Es el conjunto exacto de
/// destinatarios que debe traer el `copias` de un mensaje/evento de sala.
pub fn miembros_ids(db: &Connection, sala_id: i64) -> DbResult<Vec<i64>> {
    let mut stmt = db.prepare("SELECT usuario_id FROM sala_miembros WHERE sala_id = ?1")?;
    let filas = stmt.query_map(params![sala_id], |row| row.get::<_, i64>(0))?;
    filas.collect()
}

/// Miembros de una sala con su `Usuario` completo (incluida la clave
/// pública: el cliente la necesita para cifrar la copia de cada uno).
pub fn miembros(db: &Connection, sala_id: i64) -> DbResult<Vec<Usuario>> {
    let mut stmt = db.prepare(
        "SELECT u.id, u.nombre, u.codigo_publico, u.estado, u.es_admin,
                u.clave_publica, (u.foto_perfil IS NOT NULL)
           FROM sala_miembros sm
           JOIN usuarios u ON u.id = sm.usuario_id
          WHERE sm.sala_id = ?1 ORDER BY u.nombre ASC",
    )?;
    let filas = stmt.query_map(params![sala_id], usuario_desde_fila)?;
    filas.collect()
}

// ---------------------------------------------------------------------------
// Mensajes cifrados (fan-out: una copia por destinatario)
// ---------------------------------------------------------------------------

/// Lee un mensaje desde el punto de vista de `solicitante_id`: la fila
/// trae la copia de ese destinatario y `dm_con` se calcula para él.
fn mensaje_desde_fila(
    row: &rusqlite::Row<'_>,
    solicitante_id: i64,
) -> rusqlite::Result<MensajeCifrado> {
    let sala_id: Option<i64> = row.get(1)?;
    let dm_para: Option<i64> = row.get(2)?;
    let autor_id: i64 = row.get(3)?;
    let dm_con = dm_para.map(|para| {
        if autor_id == solicitante_id {
            para
        } else {
            autor_id
        }
    });
    let destinatarios: i64 = row.get(11)?;
    let entregados: i64 = row.get(12)?;
    let leidos: i64 = row.get(13)?;
    // Solo el autor ve el estado de su mensaje.
    let estado = if autor_id == solicitante_id {
        Some(estado_agregado(destinatarios, entregados, leidos).to_string())
    } else {
        None
    };
    Ok(MensajeCifrado {
        id: row.get(0)?,
        sala_id,
        dm_con,
        autor_id,
        autor_nombre: row.get(4)?,
        tipo: row.get(5)?,
        archivo_id: row.get(6)?,
        iv: row.get(7)?,
        ciphertext: row.get(8)?,
        creado_en: row.get(9)?,
        expira_en: row.get(10)?,
        estado,
        entregados: if autor_id == solicitante_id { entregados } else { 0 },
        leidos: if autor_id == solicitante_id { leidos } else { 0 },
        destinatarios: if autor_id == solicitante_id { destinatarios } else { 0 },
    })
}

/// Estado agregado: sin otros destinatarios (chat consigo mismo) es
/// "leido" de inmediato; en grupo exige a todos.
fn estado_agregado(destinatarios: i64, entregados: i64, leidos: i64) -> &'static str {
    if destinatarios == 0 || leidos >= destinatarios {
        "leido"
    } else if entregados >= destinatarios {
        "entregado"
    } else {
        "enviado"
    }
}

const SELECT_MENSAJE_CIFRADO: &str =
    "SELECT m.id, m.sala_id, m.dm_para, m.autor_id, u.nombre, m.tipo,
            m.archivo_id, c.iv, c.ciphertext, m.creado_en, m.expira_en,
            (SELECT COUNT(*) FROM copias_mensaje x
              WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id),
            (SELECT COUNT(*) FROM copias_mensaje x
              WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id
                AND x.entregado_en IS NOT NULL),
            (SELECT COUNT(*) FROM copias_mensaje x
              WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id
                AND x.leido_en IS NOT NULL)
       FROM mensajes m
       JOIN usuarios u ON u.id = m.autor_id
       JOIN copias_mensaje c ON c.mensaje_id = m.id";

/// Inserta un mensaje cifrado con todas sus copias en una transacción y
/// devuelve la vista del autor (su propia copia). `main.rs` ya validó que
/// el conjunto de destinatarios es el exacto y que `expira_en` (si viene)
/// es un instante UTC futuro en formato canónico; aquí solo se guarda.
/// La expiración es por mensaje: todas las copias vencen a la vez.
pub fn insertar_mensaje_cifrado(
    db: &Connection,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    autor_id: i64,
    tipo: &str,
    archivo_id: Option<i64>,
    copias: &[CopiaEntrada],
    expira_en: Option<&str>,
) -> DbResult<MensajeCifrado> {
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO mensajes
             (sala_id, dm_para, autor_id, tipo, archivo_id, creado_en, expira_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            sala_id,
            dm_para,
            autor_id,
            tipo,
            archivo_id,
            ahora_iso(),
            expira_en
        ],
    )?;
    let mensaje_id = tx.last_insert_rowid();
    let ahora = ahora_iso();
    for copia in copias {
        // La copia del autor nace entregada y leída (es suya).
        let propia = copia.destinatario_id == autor_id;
        tx.execute(
            "INSERT INTO copias_mensaje
                 (mensaje_id, destinatario_id, iv, ciphertext,
                  entregado_en, leido_en)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mensaje_id,
                copia.destinatario_id,
                copia.iv,
                copia.ciphertext,
                if propia { Some(&ahora) } else { None },
                if propia { Some(&ahora) } else { None },
            ],
        )?;
    }
    // Recién insertado con copia para el autor: la fila existe seguro.
    let mensaje = obtener_mensaje_para(&tx, mensaje_id, autor_id)?;
    tx.commit()?;
    Ok(mensaje.expect("mensaje recién insertado"))
}

/// Un mensaje tal como lo ve un destinatario; `None` si no tiene copia
/// (p. ej. entró a la sala después de que se envió). OJO: no filtra
/// expirados —solo se usa para la vista del autor recién insertado—;
/// para servir historial están las dos funciones siguientes, que sí.
pub fn obtener_mensaje_para(
    db: &Connection,
    mensaje_id: i64,
    destinatario_id: i64,
) -> DbResult<Option<MensajeCifrado>> {
    db.query_row(
        &format!("{SELECT_MENSAJE_CIFRADO} WHERE m.id = ?1 AND c.destinatario_id = ?2"),
        params![mensaje_id, destinatario_id],
        |row| mensaje_desde_fila(row, destinatario_id),
    )
    .optional()
}

/// Historial de una sala para un miembro: SOLO mensajes de los que tiene
/// copia y que no han expirado. Un miembro nuevo no ve lo anterior a su
/// entrada, porque nadie cifró una copia para él; y un efímero vencido
/// no se devuelve aunque la limpieza física aún no lo haya borrado.
pub fn mensajes_de_sala_para(
    db: &Connection,
    sala_id: i64,
    usuario_id: i64,
) -> DbResult<Vec<MensajeCifrado>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_MENSAJE_CIFRADO}
          WHERE m.sala_id = ?1 AND c.destinatario_id = ?2
            AND (m.expira_en IS NULL OR m.expira_en > ?3)
          ORDER BY m.id ASC"
    ))?;
    let filas = stmt.query_map(params![sala_id, usuario_id, ahora_iso_utc()], |row| {
        mensaje_desde_fila(row, usuario_id)
    })?;
    filas.collect()
}

/// Historial DM entre dos usuarios para uno de ellos (solo sus copias,
/// sin expirados, igual que en sala).
pub fn mensajes_dm_para(
    db: &Connection,
    usuario_id: i64,
    otro_id: i64,
) -> DbResult<Vec<MensajeCifrado>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_MENSAJE_CIFRADO}
          WHERE m.sala_id IS NULL
            AND ((m.autor_id = ?1 AND m.dm_para = ?2)
              OR (m.autor_id = ?2 AND m.dm_para = ?1))
            AND c.destinatario_id = ?1
            AND (m.expira_en IS NULL OR m.expira_en > ?3)
          ORDER BY m.id ASC"
    ))?;
    let filas = stmt.query_map(params![usuario_id, otro_id, ahora_iso_utc()], |row| {
        mensaje_desde_fila(row, usuario_id)
    })?;
    filas.collect()
}

/// Agregado de estado de un mensaje, o `None` si no existe.
fn estado_de_mensaje(db: &Connection, mensaje_id: i64) -> DbResult<Option<EstadoMensaje>> {
    db.query_row(
        "SELECT m.autor_id,
                (SELECT COUNT(*) FROM copias_mensaje x
                  WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id),
                (SELECT COUNT(*) FROM copias_mensaje x
                  WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id
                    AND x.entregado_en IS NOT NULL),
                (SELECT COUNT(*) FROM copias_mensaje x
                  WHERE x.mensaje_id = m.id AND x.destinatario_id != m.autor_id
                    AND x.leido_en IS NOT NULL)
           FROM mensajes m WHERE m.id = ?1",
        params![mensaje_id],
        |row| {
            let destinatarios: i64 = row.get(1)?;
            let entregados: i64 = row.get(2)?;
            let leidos: i64 = row.get(3)?;
            Ok(EstadoMensaje {
                mensaje_id,
                autor_id: row.get(0)?,
                estado: estado_agregado(destinatarios, entregados, leidos).to_string(),
                entregados,
                leidos,
                destinatarios,
            })
        },
    )
    .optional()
}

/// Marca entregada la copia de `usuario_id` (recibió el mensaje por WS
/// o descargó el historial). Devuelve el agregado para avisar al autor,
/// o `None` si ya estaba marcada o no tiene copia ajena.
pub fn marcar_entregado(
    db: &Connection,
    mensaje_id: i64,
    usuario_id: i64,
) -> DbResult<Option<EstadoMensaje>> {
    let cambiadas = db.execute(
        "UPDATE copias_mensaje SET entregado_en = ?3
          WHERE mensaje_id = ?1 AND destinatario_id = ?2
            AND entregado_en IS NULL
            AND EXISTS (SELECT 1 FROM mensajes m
                         WHERE m.id = ?1 AND m.autor_id != ?2)",
        params![mensaje_id, usuario_id, ahora_iso()],
    )?;
    if cambiadas == 0 {
        return Ok(None);
    }
    estado_de_mensaje(db, mensaje_id)
}

/// Marca entregadas las copias de `usuario_id` de una lista de
/// mensajes (historial servido). Devuelve agregados a avisar.
pub fn marcar_entregados_lista(
    db: &Connection,
    usuario_id: i64,
    mensaje_ids: &[i64],
) -> DbResult<Vec<EstadoMensaje>> {
    let mut estados = Vec::new();
    for id in mensaje_ids {
        if let Some(estado) = marcar_entregado(db, *id, usuario_id)? {
            estados.push(estado);
        }
    }
    Ok(estados)
}

/// Marca leídos (y entregados) todos los mensajes ajenos no leídos de
/// una conversación para `usuario_id`, al abrirla. `sala_id` para grupo
/// o `dm_con` para DM. Devuelve agregados para avisar a cada autor.
/// Los expirados no se marcan: ya no existen para el lector.
pub fn marcar_leidos_conversacion(
    db: &Connection,
    usuario_id: i64,
    sala_id: Option<i64>,
    dm_con: Option<i64>,
) -> DbResult<Vec<EstadoMensaje>> {
    let mut stmt = db.prepare(
        "SELECT m.id FROM mensajes m
           JOIN copias_mensaje c ON c.mensaje_id = m.id
          WHERE c.destinatario_id = ?1 AND m.autor_id != ?1
            AND c.leido_en IS NULL
            AND (m.expira_en IS NULL OR m.expira_en > ?4)
            AND ((?2 IS NOT NULL AND m.sala_id = ?2)
              OR (?3 IS NOT NULL AND m.sala_id IS NULL
                  AND ((m.autor_id = ?1 AND m.dm_para = ?3)
                    OR (m.autor_id = ?3 AND m.dm_para = ?1))))",
    )?;
    let ids: Vec<i64> = stmt
        .query_map(
            params![usuario_id, sala_id, dm_con, ahora_iso_utc()],
            |row| row.get(0),
        )?
        .collect::<Result<_, _>>()?;
    drop(stmt);
    let ahora = ahora_iso();
    let mut estados = Vec::new();
    for id in ids {
        db.execute(
            "UPDATE copias_mensaje
                SET leido_en = ?3,
                    entregado_en = COALESCE(entregado_en, ?3)
              WHERE mensaje_id = ?1 AND destinatario_id = ?2
                AND leido_en IS NULL",
            params![id, usuario_id, ahora],
        )?;
        if let Some(estado) = estado_de_mensaje(db, id)? {
            estados.push(estado);
        }
    }
    Ok(estados)
}

// ---------------------------------------------------------------------------
// Archivos cifrados (blob opaco en disco; descarga solo con autorización)
// ---------------------------------------------------------------------------

fn archivo_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<Archivo> {
    Ok(Archivo {
        id: row.get(0)?,
        autor_id: row.get(1)?,
        sala_id: row.get(2)?,
        dm_para: row.get(3)?,
        nombre_disco: row.get(4)?,
        tamano: row.get(5)?,
        creado_en: row.get(6)?,
    })
}

pub fn insertar_archivo(
    db: &Connection,
    autor_id: i64,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    nombre_disco: &str,
    tamano: i64,
) -> DbResult<Archivo> {
    db.execute(
        "INSERT INTO archivos (autor_id, sala_id, dm_para, nombre_disco, tamano, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![autor_id, sala_id, dm_para, nombre_disco, tamano, ahora_iso()],
    )?;
    let archivo = obtener_archivo(db, db.last_insert_rowid())?;
    Ok(archivo.expect("archivo recién insertado"))
}

pub fn obtener_archivo(db: &Connection, archivo_id: i64) -> DbResult<Option<Archivo>> {
    db.query_row(
        "SELECT id, autor_id, sala_id, dm_para, nombre_disco, tamano, creado_en
           FROM archivos WHERE id = ?1",
        params![archivo_id],
        archivo_desde_fila,
    )
    .optional()
}

/// ¿Puede este usuario descargar el archivo? Solo si es el autor o si
/// tiene copia del mensaje que lo adjunta, y ese mensaje no ha
/// expirado: un efímero vencido no se descarga aunque la limpieza
/// física aún no haya borrado el blob. Ser miembro de la sala NO
/// basta: quien entró después no recibió copia (ni la clave del archivo).
pub fn usuario_puede_descargar(
    db: &Connection,
    archivo_id: i64,
    usuario_id: i64,
) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM mensajes m
               JOIN archivos a ON a.id = m.archivo_id
              WHERE m.archivo_id = ?1
                AND (m.expira_en IS NULL OR m.expira_en > ?3)
                AND (a.autor_id = ?2
                     OR EXISTS(SELECT 1 FROM copias_mensaje c
                                WHERE c.mensaje_id = m.id
                                  AND c.destinatario_id = ?2)))",
        params![archivo_id, usuario_id, ahora_iso_utc()],
        |row| row.get::<_, bool>(0),
    )
}

/// Borra el registro de un archivo (limpieza si falla crear su mensaje;
/// el blob en disco lo borra `main.rs`).
pub fn borrar_archivo(db: &Connection, archivo_id: i64) -> DbResult<()> {
    db.execute("DELETE FROM archivos WHERE id = ?1", params![archivo_id])?;
    Ok(())
}

/// Borra físicamente los mensajes efímeros ya vencidos: sus copias y
/// la fila del mensaje, y el registro del archivo adjunto si ya no
/// queda ningún mensaje que lo adjunte (en el flujo normal es 1 a 1,
/// pero no se asume). Devuelve lo borrado para que `main.rs` elimine
/// los blobs de disco y avise por WS a quienes tenían copia.
///
/// En lotes de 500 para no retener la conexión si hay un atraso grande
/// (p. ej. tras un apagado largo): la tarea periódica sigue drenando
/// en las siguientes pasadas. El historial y la descarga filtran
/// expirados por su cuenta, así que este loteo nunca sirve un vencido.
pub fn limpiar_mensajes_expirados(db: &Connection) -> DbResult<Vec<MensajeExpirado>> {
    let tx = db.unchecked_transaction()?;
    // (id, sala_id, dm_para, autor_id, expira_en, archivo_id, nombre_disco)
    let vencidos: Vec<(
        i64,
        Option<i64>,
        Option<i64>,
        i64,
        String,
        Option<i64>,
        Option<String>,
    )> = {
        let mut stmt = tx.prepare(
            "SELECT m.id, m.sala_id, m.dm_para, m.autor_id, m.expira_en,
                    m.archivo_id, a.nombre_disco
               FROM mensajes m
               LEFT JOIN archivos a ON a.id = m.archivo_id
              WHERE m.expira_en IS NOT NULL AND m.expira_en <= ?1
              ORDER BY m.expira_en ASC, m.id ASC
              LIMIT 500",
        )?;
        let filas = stmt.query_map(params![ahora_iso_utc()], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })?;
        filas.collect::<DbResult<Vec<_>>>()?
    };

    let mut borrados = Vec::new();
    for (id, sala_id, dm_para, autor_id, expira_en, archivo_id, nombre_disco) in vencidos {
        // A quién avisar: los destinatarios con copia, antes de borrarla.
        let destinatarios: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT destinatario_id FROM copias_mensaje WHERE mensaje_id = ?1",
            )?;
            let filas = stmt.query_map(params![id], |row| row.get::<_, i64>(0))?;
            filas.collect::<DbResult<Vec<i64>>>()?
        };
        tx.execute(
            "DELETE FROM copias_mensaje WHERE mensaje_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM mensajes WHERE id = ?1", params![id])?;

        // El blob solo muere si ningún mensaje restante lo adjunta.
        let mut nombre_disco = nombre_disco;
        if let Some(archivo_id) = archivo_id {
            let quedan: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM mensajes WHERE archivo_id = ?1)",
                params![archivo_id],
                |row| row.get::<_, bool>(0),
            )?;
            if quedan {
                nombre_disco = None;
            } else {
                tx.execute("DELETE FROM archivos WHERE id = ?1", params![archivo_id])?;
            }
        }

        borrados.push(MensajeExpirado {
            id,
            sala_id,
            dm_para,
            autor_id,
            destinatarios,
            nombre_disco,
            expira_en,
        });
    }
    tx.commit()?;
    Ok(borrados)
}

// ---------------------------------------------------------------------------
// Eventos cifrados (fan-out igual que mensajes)
// ---------------------------------------------------------------------------

/// Lee un evento desde el punto de vista de `solicitante_id`: la fila
/// trae su copia y `dm_con` se calcula para él.
fn evento_desde_fila(
    row: &rusqlite::Row<'_>,
    solicitante_id: i64,
) -> rusqlite::Result<EventoCifrado> {
    let sala_id: Option<i64> = row.get(1)?;
    let dm_para: Option<i64> = row.get(2)?;
    let creado_por: i64 = row.get(4)?;
    let dm_con = dm_para.map(|para| {
        if creado_por == solicitante_id {
            para
        } else {
            creado_por
        }
    });
    Ok(EventoCifrado {
        id: row.get(0)?,
        sala_id,
        dm_con,
        fecha_hora: row.get(3)?,
        creado_por,
        creado_en: row.get(5)?,
        iv: row.get(6)?,
        ciphertext: row.get(7)?,
    })
}

const SELECT_EVENTO_CIFRADO: &str =
    "SELECT e.id, e.sala_id, e.dm_para, e.fecha_hora, e.creado_por,
            e.creado_en, c.iv, c.ciphertext
       FROM eventos e
       JOIN copias_evento c ON c.evento_id = e.id";

/// Inserta un evento cifrado con sus copias y devuelve la vista del
/// creador (su propia copia). Exactamente uno de `sala_id`/`dm_para`
/// viene con valor: grupo o conversación privada.
pub fn insertar_evento_cifrado(
    db: &Connection,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    creado_por: i64,
    fecha_hora: &str,
    copias: &[CopiaEntrada],
) -> DbResult<EventoCifrado> {
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO eventos (sala_id, dm_para, fecha_hora, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![sala_id, dm_para, fecha_hora, creado_por, ahora_iso()],
    )?;
    let evento_id = tx.last_insert_rowid();
    for copia in copias {
        tx.execute(
            "INSERT INTO copias_evento (evento_id, destinatario_id, iv, ciphertext)
             VALUES (?1, ?2, ?3, ?4)",
            params![evento_id, copia.destinatario_id, copia.iv, copia.ciphertext],
        )?;
    }
    let evento = obtener_evento_para(&tx, evento_id, creado_por)?;
    tx.commit()?;
    Ok(evento.expect("evento recién insertado"))
}

pub fn obtener_evento_para(
    db: &Connection,
    evento_id: i64,
    destinatario_id: i64,
) -> DbResult<Option<EventoCifrado>> {
    db.query_row(
        &format!("{SELECT_EVENTO_CIFRADO} WHERE e.id = ?1 AND c.destinatario_id = ?2"),
        params![evento_id, destinatario_id],
        |row| evento_desde_fila(row, destinatario_id),
    )
    .optional()
}

/// Eventos de una sala para un miembro: solo los que tienen copia suya.
pub fn eventos_de_sala_para(
    db: &Connection,
    sala_id: i64,
    usuario_id: i64,
) -> DbResult<Vec<EventoCifrado>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO_CIFRADO}
          WHERE e.sala_id = ?1 AND c.destinatario_id = ?2
          ORDER BY e.fecha_hora ASC, e.id ASC"
    ))?;
    let filas = stmt.query_map(params![sala_id, usuario_id], |row| {
        evento_desde_fila(row, usuario_id)
    })?;
    filas.collect()
}

/// Eventos de un DM entre dos usuarios para uno de ellos (solo sus copias).
pub fn eventos_dm_para(
    db: &Connection,
    usuario_id: i64,
    otro_id: i64,
) -> DbResult<Vec<EventoCifrado>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO_CIFRADO}
          WHERE e.sala_id IS NULL
            AND ((e.creado_por = ?1 AND e.dm_para = ?2)
              OR (e.creado_por = ?2 AND e.dm_para = ?1))
            AND c.destinatario_id = ?1
          ORDER BY e.fecha_hora ASC, e.id ASC"
    ))?;
    let filas = stmt.query_map(params![usuario_id, otro_id], |row| {
        evento_desde_fila(row, usuario_id)
    })?;
    filas.collect()
}

fn evento_base_desde_fila(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventoBase> {
    Ok(EventoBase {
        id: row.get(0)?,
        sala_id: row.get(1)?,
        dm_para: row.get(2)?,
        fecha_hora: row.get(3)?,
        creado_por: row.get(4)?,
        creado_en: row.get(5)?,
    })
}

const SELECT_EVENTO_BASE: &str =
    "SELECT id, sala_id, dm_para, fecha_hora, creado_por, creado_en FROM eventos";

/// Metadatos de un evento sin copia (para comprobar quién lo creó).
pub fn obtener_evento(db: &Connection, evento_id: i64) -> DbResult<Option<EventoBase>> {
    db.query_row(
        &format!("{SELECT_EVENTO_BASE} WHERE id = ?1"),
        params![evento_id],
        evento_base_desde_fila,
    )
    .optional()
}

/// Borra un evento y todas sus copias.
pub fn borrar_evento(db: &Connection, evento_id: i64) -> DbResult<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM copias_evento WHERE evento_id = ?1",
        params![evento_id],
    )?;
    tx.execute("DELETE FROM eventos WHERE id = ?1", params![evento_id])?;
    tx.commit()?;
    Ok(())
}

/// Eventos aún sin avisar (para la tarea de recordatorios).
pub fn eventos_sin_avisar(db: &Connection) -> DbResult<Vec<EventoBase>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO_BASE} WHERE avisado = 0 ORDER BY fecha_hora ASC"
    ))?;
    let filas = stmt.query_map([], evento_base_desde_fila)?;
    filas.collect()
}

/// Copias de un evento (para difundir el recordatorio personalizado:
/// cada destinatario recibe la suya, nadie recibe la de otro).
pub fn copias_de_evento(db: &Connection, evento_id: i64) -> DbResult<Vec<CopiaEntrada>> {
    let mut stmt = db.prepare(
        "SELECT destinatario_id, iv, ciphertext FROM copias_evento
          WHERE evento_id = ?1",
    )?;
    let filas = stmt.query_map(params![evento_id], |row| {
        Ok(CopiaEntrada {
            destinatario_id: row.get(0)?,
            iv: row.get(1)?,
            ciphertext: row.get(2)?,
        })
    })?;
    filas.collect()
}

pub fn marcar_evento_avisado(db: &Connection, evento_id: i64) -> DbResult<()> {
    db.execute(
        "UPDATE eventos SET avisado = 1 WHERE id = ?1",
        params![evento_id],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Conversaciones (lista propia: DM con amigos + grupos)
// ---------------------------------------------------------------------------

/// Conversaciones del usuario mezclando DM y grupos, ordenadas por
/// actividad reciente descendente. Incluye un DM por cada amigo aceptado
/// aunque aún no haya mensajes (`ultimo_mensaje_en` null, al final) y
/// todos los grupos donde es miembro.
///
/// La actividad es el `MAX(creado_en)` de los mensajes de esa
/// conversación DE LOS QUE EL USUARIO TIENE COPIA y que no han
/// expirado: en un grupo al que entró tarde, la actividad anterior a
/// su entrada no le concierne (ni la puede leer), y un efímero vencido
/// no debe seguir marcando actividad. `creado_en` es RFC 3339 en UTC,
/// así que el orden lexicográfico coincide con el cronológico.
pub fn conversaciones_de_usuario(
    db: &Connection,
    usuario_id: i64,
) -> DbResult<Vec<Conversacion>> {
    let mut stmt = db.prepare(
        "SELECT tipo, id, nombre, codigo, tiene_foto, ultimo_mensaje_en
           FROM (
               SELECT 'dm' AS tipo, u.id AS id, u.nombre AS nombre,
                      NULL AS codigo, (u.foto_perfil IS NOT NULL) AS tiene_foto,
                      (SELECT MAX(m.creado_en)
                         FROM mensajes m
                         JOIN copias_mensaje c
                           ON c.mensaje_id = m.id AND c.destinatario_id = ?1
                        WHERE m.sala_id IS NULL
                          AND ((m.autor_id = ?1 AND m.dm_para = u.id)
                            OR (m.autor_id = u.id AND m.dm_para = ?1))
                          AND (m.expira_en IS NULL OR m.expira_en > ?2)
                      ) AS ultimo_mensaje_en
                 FROM amistades am
                 JOIN usuarios u
                   ON u.id = CASE WHEN am.solicitante_id = ?1
                                  THEN am.destinatario_id
                                  ELSE am.solicitante_id END
                WHERE am.estado = 'aceptada'
                  AND (am.solicitante_id = ?1 OR am.destinatario_id = ?1)
               UNION ALL
               SELECT 'dm' AS tipo, u.id AS id, u.nombre AS nombre,
                      NULL AS codigo, (u.foto_perfil IS NOT NULL) AS tiene_foto,
                      (SELECT MAX(m.creado_en)
                         FROM mensajes m
                         JOIN copias_mensaje c
                           ON c.mensaje_id = m.id AND c.destinatario_id = ?1
                        WHERE m.sala_id IS NULL
                          AND m.autor_id = ?1 AND m.dm_para = ?1
                          AND (m.expira_en IS NULL OR m.expira_en > ?2)
                      ) AS ultimo_mensaje_en
                 FROM usuarios u
                WHERE u.id = ?1
               UNION ALL
               SELECT 'grupo' AS tipo, s.id AS id, s.nombre AS nombre,
                      s.codigo AS codigo, 0 AS tiene_foto,
                      (SELECT MAX(m.creado_en)
                         FROM mensajes m
                         JOIN copias_mensaje c
                           ON c.mensaje_id = m.id AND c.destinatario_id = ?1
                        WHERE m.sala_id = s.id
                          AND (m.expira_en IS NULL OR m.expira_en > ?2)
                      ) AS ultimo_mensaje_en
                 FROM salas s
                 JOIN sala_miembros sm ON sm.sala_id = s.id
                WHERE sm.usuario_id = ?1
           )
          ORDER BY (ultimo_mensaje_en IS NULL) ASC,
                   ultimo_mensaje_en DESC,
                   nombre ASC",
    )?;
    let filas = stmt.query_map(params![usuario_id, ahora_iso_utc()], |row| {
        Ok(Conversacion {
            tipo: row.get(0)?,
            id: row.get(1)?,
            nombre: row.get(2)?,
            codigo: row.get(3)?,
            tiene_foto: row.get::<_, i64>(4)? != 0,
            ultimo_mensaje_en: row.get(5)?,
        })
    })?;
    filas.collect()
}

// ---------------------------------------------------------------------------
// Permiso de descarga de multimedia por conversación
// ---------------------------------------------------------------------------
// Cada propietario guarda su propio interruptor; la descarga fuera de la
// app solo se permite si TODOS los propietarios actuales lo tienen
// activado (DM: ambos; grupo: todos los miembros; chat consigo mismo:
// solo uno mismo). La clave de conversación es "dm:<min>:<max>" o
// "sala:<id>", la misma forma que el contexto de cifrado del cliente.

pub fn permiso_descarga_de(
    db: &Connection,
    usuario_id: i64,
    conversacion: &str,
) -> DbResult<bool> {
    let valor: Option<i64> = db
        .query_row(
            "SELECT permitir FROM permisos_descarga
              WHERE usuario_id = ?1 AND conversacion = ?2",
            params![usuario_id, conversacion],
            |row| row.get(0),
        )
        .optional()?;
    Ok(valor.unwrap_or(0) != 0)
}

pub fn poner_permiso_descarga(
    db: &Connection,
    usuario_id: i64,
    conversacion: &str,
    permitir: bool,
) -> DbResult<()> {
    db.execute(
        "INSERT INTO permisos_descarga
             (usuario_id, conversacion, permitir, actualizado_en)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(usuario_id, conversacion)
         DO UPDATE SET permitir = excluded.permitir,
                       actualizado_en = excluded.actualizado_en",
        params![usuario_id, conversacion, permitir as i64, ahora_iso()],
    )?;
    Ok(())
}

/// ¿Hay ya algún admin en la BD? (para no dar admin a registros nuevos)
pub fn hay_admin(db: &Connection) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE es_admin = 1)",
        [],
        |row| row.get::<_, bool>(0),
    )
}
