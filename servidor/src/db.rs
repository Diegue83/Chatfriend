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
//! ## Motores: Postgres (Neon) con fallback SQLite (v0.6.0)
//!
//! La API de este módulo sigue siendo síncrona y por entidad: cada
//! función recibe `&Conexion`. `Conexion` es una capa propia con dos
//! motores intercambiables tras el `Mutex` de `AppState`:
//!
//! - Si existe `DATABASE_URL` (p. ej. la connection string de Neon,
//!   `postgres://...?sslmode=require`), se usa Postgres con el cliente
//!   síncrono del crate `postgres` + TLS (`postgres-native-tls`). Una
//!   sola conexión: a esta escala basta, y si Neon la cierra por
//!   inactividad, la siguiente operación fuera de transacción
//!   reconecta y reintenta una vez. Al arrancar se reintenta con
//!   backoff unos segundos por si Neon está despertando.
//! - Si no, SQLite como siempre (`DATABASE_PATH`), con los blobs en
//!   disco (`UPLOADS_DIR`). En Render eso sigue siendo efímero.
//!
//! Todo el SQL de abajo se escribe una sola vez, en un dialecto común:
//! placeholders `?1, ?2, ...` (la capa los traduce a `$1, $2, ...` en
//! Postgres), booleanos como `TRUE`/`FALSE` y parámetros `bool`
//! (SQLite los guarda 0/1; Postgres, `BOOLEAN`), `ON CONFLICT ... DO
//! UPDATE` con `excluded.` (válido en ambos) y nada de funciones
//! específicas de un motor. Los ids generados salen de
//! `Conexion::insertar` (`last_insert_rowid` en SQLite,
//! `RETURNING id` en Postgres). En Postgres las columnas enteras son
//! `BIGINT` (los parámetros viajan como `i64`), la foto de perfil y
//! los blobs de `archivos.datos` son `BYTEA` (en SQLite, `BLOB`).
//!
//! Blobs multimedia: con Postgres el blob cifrado vive en
//! `archivos.datos` (BYTEA) y persiste con el resto de la BD; sin
//! `DATABASE_URL` va a disco como antes y `datos` queda NULL. Ojo al
//! límite de almacenamiento del plan gratuito de Neon (~0.5 GB):
//! cada archivo sigue pudiendo pesar hasta 50 MB, así que unos pocos
//! vídeos llenan la cuota; los efímeros ayudan porque la limpieza
//! borra la fila (y con ella el BYTEA).

use std::cell::RefCell;
use std::fmt;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};

/// Error de la capa de datos, sea cual sea el motor. `main.rs` solo lo
/// convierte a respuesta 500, sin mirar su interior.
#[derive(Debug)]
pub enum DbError {
    Sqlite(rusqlite::Error),
    Postgres(postgres::Error),
    /// `query_row` sin filas (equivalente al `QueryReturnedNoRows` de
    /// rusqlite): `Opcional::optional` lo convierte en `None`.
    SinFilas,
    Otro(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Sqlite(e) => write!(f, "sqlite: {e}"),
            DbError::Postgres(e) => write!(f, "postgres: {e}"),
            DbError::SinFilas => write!(f, "la consulta no devolvió filas"),
            DbError::Otro(mensaje) => write!(f, "{mensaje}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        DbError::Sqlite(e)
    }
}

impl From<postgres::Error> for DbError {
    fn from(e: postgres::Error) -> Self {
        DbError::Postgres(e)
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// Como el `OptionalExtension` de rusqlite: `query_row(...).optional()`
/// devuelve `None` si no hubo fila, y propaga cualquier otro error.
trait Opcional<T> {
    fn optional(self) -> DbResult<Option<T>>;
}

impl<T> Opcional<T> for DbResult<T> {
    fn optional(self) -> DbResult<Option<T>> {
        match self {
            Ok(valor) => Ok(Some(valor)),
            Err(DbError::SinFilas) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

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
// Capa de conexión: un solo SQL, dos motores (SQLite / Postgres)
// ---------------------------------------------------------------------------
//
// Las funciones por entidad de abajo usan una API mínima con la misma
// forma que la de rusqlite (`execute`, `query_row`, `prepare` +
// `query_map`, `execute_batch`, `unchecked_transaction`), así que el
// SQL se escribe una vez con placeholders `?N` y la capa traduce:
//
// - Parámetros: `params![...]` (macro propia) convierte cada valor a
//   `Valor` clonándolo; a esta escala clonar strings es irrelevante y
//   evita lifetimes en la API. Los NULL van tipados (`NuloEntero`,
//   `NuloTexto`, `NuloBytes`) porque Postgres exige saber el tipo de
//   cada parámetro también cuando es NULL.
// - Filas: `Fila` guarda `Valor`s ya convertidos; `row.get::<T>(i)`
//   convierte con tolerancia entre motores (un booleano de Postgres
//   se puede leer como `i64` 0/1 y un 0/1 de SQLite como `bool`, un
//   `COUNT(*)` es `i64` en ambos).
// - Transacciones: `BEGIN`/`COMMIT`/`ROLLBACK` explícitos sobre la
//   única conexión; si el `Transaccion` se suelta sin `commit`
//   (p. ej. un `?` que sale antes), su `Drop` hace ROLLBACK.

/// Un valor que viaja como parámetro o vuelve en una fila.
#[derive(Clone, Debug)]
enum Valor {
    NuloEntero,
    NuloTexto,
    NuloBytes,
    Entero(i64),
    Texto(String),
    Booleano(bool),
    Bytes(Vec<u8>),
}

/// Conversión a `Valor` para la macro `params!`: se invoca sobre una
/// referencia al valor escrito, así `params![copia.iv]` clona el
/// string en vez de moverlo fuera de la copia prestada.
trait AValor {
    fn a_valor(&self) -> Valor;
}

impl AValor for i64 {
    fn a_valor(&self) -> Valor {
        Valor::Entero(*self)
    }
}
impl AValor for bool {
    fn a_valor(&self) -> Valor {
        Valor::Booleano(*self)
    }
}
impl AValor for String {
    fn a_valor(&self) -> Valor {
        Valor::Texto(self.clone())
    }
}
impl AValor for &str {
    fn a_valor(&self) -> Valor {
        Valor::Texto((*self).to_owned())
    }
}
impl AValor for &[u8] {
    fn a_valor(&self) -> Valor {
        Valor::Bytes(self.to_vec())
    }
}
impl AValor for Option<i64> {
    fn a_valor(&self) -> Valor {
        match self {
            Some(v) => Valor::Entero(*v),
            None => Valor::NuloEntero,
        }
    }
}
impl AValor for Option<String> {
    fn a_valor(&self) -> Valor {
        match self {
            Some(v) => Valor::Texto(v.clone()),
            None => Valor::NuloTexto,
        }
    }
}
impl AValor for Option<&str> {
    fn a_valor(&self) -> Valor {
        match self {
            Some(v) => Valor::Texto((*v).to_owned()),
            None => Valor::NuloTexto,
        }
    }
}
impl AValor for Option<&String> {
    fn a_valor(&self) -> Valor {
        match self {
            Some(v) => Valor::Texto((*v).clone()),
            None => Valor::NuloTexto,
        }
    }
}
impl AValor for Option<&[u8]> {
    fn a_valor(&self) -> Valor {
        match self {
            Some(v) => Valor::Bytes(v.to_vec()),
            None => Valor::NuloBytes,
        }
    }
}

/// Sustituye al `params!` de rusqlite: `params![a, b]` -> `Vec<Valor>`.
macro_rules! params {
    () => {
        Vec::<Valor>::new()
    };
    ($($valor:expr),+ $(,)?) => {
        vec![$(AValor::a_valor(&$valor)),+]
    };
}

/// Una fila ya convertida a `Valor`s, en el orden del SELECT.
struct Fila {
    valores: Vec<Valor>,
}

trait DesdeValor: Sized {
    fn desde_valor(valor: &Valor) -> DbResult<Self>;
}

impl DesdeValor for i64 {
    fn desde_valor(valor: &Valor) -> DbResult<Self> {
        match valor {
            Valor::Entero(v) => Ok(*v),
            // BOOLEAN de Postgres leído como 0/1 (es_admin, tiene_foto).
            Valor::Booleano(v) => Ok(*v as i64),
            otro => Err(DbError::Otro(format!("se esperaba entero, llegó {otro:?}"))),
        }
    }
}

impl DesdeValor for bool {
    fn desde_valor(valor: &Valor) -> DbResult<Self> {
        match valor {
            Valor::Booleano(v) => Ok(*v),
            // EXISTS(...) en SQLite devuelve 0/1.
            Valor::Entero(v) => Ok(*v != 0),
            otro => Err(DbError::Otro(format!("se esperaba booleano, llegó {otro:?}"))),
        }
    }
}

impl DesdeValor for String {
    fn desde_valor(valor: &Valor) -> DbResult<Self> {
        match valor {
            Valor::Texto(v) => Ok(v.clone()),
            otro => Err(DbError::Otro(format!("se esperaba texto, llegó {otro:?}"))),
        }
    }
}

impl DesdeValor for Vec<u8> {
    fn desde_valor(valor: &Valor) -> DbResult<Self> {
        match valor {
            Valor::Bytes(v) => Ok(v.clone()),
            otro => Err(DbError::Otro(format!("se esperaba bytes, llegó {otro:?}"))),
        }
    }
}

impl<T: DesdeValor> DesdeValor for Option<T> {
    fn desde_valor(valor: &Valor) -> DbResult<Self> {
        match valor {
            Valor::NuloEntero | Valor::NuloTexto | Valor::NuloBytes => Ok(None),
            otro => T::desde_valor(otro).map(Some),
        }
    }
}

impl Fila {
    fn get<T: DesdeValor>(&self, indice: usize) -> DbResult<T> {
        let valor = self.valores.get(indice).ok_or_else(|| {
            DbError::Otro(format!("la fila no tiene columna {indice}"))
        })?;
        T::desde_valor(valor)
    }
}

enum Motor {
    Sqlite(rusqlite::Connection),
    Postgres(Box<ClientePostgres>),
}

struct ClientePostgres(Option<postgres::Client>);

impl std::ops::Deref for ClientePostgres {
    type Target = postgres::Client;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("cliente Postgres ya cerrado")
    }
}

impl std::ops::DerefMut for ClientePostgres {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("cliente Postgres ya cerrado")
    }
}

impl Drop for ClientePostgres {
    fn drop(&mut self) {
        if let Some(cliente) = self.0.take() {
            soltar_fuera_de_runtime(cliente, "postgres-close");
        }
    }
}

fn soltar_fuera_de_runtime<T: Send + 'static>(valor: T, nombre_hilo: &str) {
    let compartido = std::sync::Arc::new(std::sync::Mutex::new(Some(valor)));
    let para_hilo = std::sync::Arc::clone(&compartido);
    let hilo = std::thread::Builder::new()
        .name(nombre_hilo.to_owned())
        .spawn(move || {
            let valor = para_hilo
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            drop(valor);
        });

    match hilo {
        Ok(hilo) => {
            drop(compartido);
            if hilo.join().is_err() {
                eprintln!("{nombre_hilo}: el hilo terminó con pánico");
            }
        }
        Err(error) => {
            eprintln!("{nombre_hilo}: no se pudo iniciar hilo: {error}");
            std::mem::forget(compartido);
        }
    }
}

struct Interior {
    motor: Motor,
    /// Connection string para reconectar si Neon cierra la conexión
    /// por inactividad. Solo vive en memoria; nunca se imprime.
    url_postgres: Option<String>,
    en_transaccion: bool,
}

fn ejecutar_en_hilo_postgres<T, F>(motor: &mut Motor, operacion: &mut F) -> DbResult<T>
where
    T: Send,
    F: FnMut(&mut Motor) -> DbResult<T> + Send,
{
    std::thread::scope(|scope| {
        let hilo = std::thread::Builder::new()
            .name("postgres-query".to_owned())
            .spawn_scoped(scope, || operacion(motor))
            .map_err(|error| {
                DbError::Otro(format!(
                    "no se pudo iniciar hilo de consulta Postgres: {error}"
                ))
            })?;
        hilo.join().map_err(|_| {
            DbError::Otro("el hilo de consulta Postgres terminó con pánico".to_owned())
        })?
    })
}

fn ejecutar_operacion<T, F>(motor: &mut Motor, operacion: &mut F) -> DbResult<T>
where
    T: Send,
    F: FnMut(&mut Motor) -> DbResult<T> + Send,
{
    match motor {
        Motor::Postgres(_) => ejecutar_en_hilo_postgres(motor, operacion),
        Motor::Sqlite(_) => operacion(motor),
    }
}

/// La conexión única del servidor (tras el `Mutex` de `AppState`).
/// Interior mutable con `RefCell`: los métodos toman `&self` como los
/// de rusqlite, y el `Mutex` exterior garantiza que nunca hay dos
/// hilos dentro a la vez. Cada operación toma el préstamo solo
/// durante su ejecución, nunca a través de un `.await` (esta capa es
/// síncrona) ni mientras se llama a otra función de este módulo.
pub struct Conexion {
    interior: RefCell<Interior>,
}

impl Conexion {
    /// Abre el motor según el entorno: Postgres si hay `DATABASE_URL`
    /// no vacía; si no, el archivo SQLite de `DATABASE_PATH`
    /// (defecto `mensajeria.db`), como hasta v0.5.0.
    pub fn abrir_desde_entorno() -> Result<Conexion, String> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .map(|valor| valor.trim().to_owned())
            .filter(|valor| !valor.is_empty());
        if let Some(url) = url {
            let cliente = conectar_postgres_con_reintentos(&url)?;
            return Ok(Conexion {
                interior: RefCell::new(Interior {
                    motor: Motor::Postgres(Box::new(ClientePostgres(Some(cliente)))),
                    url_postgres: Some(url),
                    en_transaccion: false,
                }),
            });
        }
        let ruta = std::env::var("DATABASE_PATH")
            .unwrap_or_else(|_| "mensajeria.db".to_owned());
        let conexion = rusqlite::Connection::open(&ruta)
            .map_err(|e| format!("no se pudo abrir la base de datos {ruta}: {e}"))?;
        Ok(Conexion {
            interior: RefCell::new(Interior {
                motor: Motor::Sqlite(conexion),
                url_postgres: None,
                en_transaccion: false,
            }),
        })
    }

    pub fn es_postgres(&self) -> bool {
        matches!(self.interior.borrow().motor, Motor::Postgres(_))
    }

    /// Ejecuta una operación sobre el motor. Si es Postgres, no hay
    /// transacción abierta y el error es "conexión cerrada" (Neon
    /// duerme el compute y cierra conexiones ociosas), reconecta y
    /// reintenta UNA vez. Dentro de transacción no se reintenta:
    /// la transacción se perdió con la conexión y reejecutar solo
    /// la última sentencia rompería la atomicidad; el error sube y
    /// la siguiente petición ya entra por la conexión nueva que
    /// abre el reintento de su primera operación... salvo que esa
    /// primera operación sea el BEGIN, que también pasa por aquí
    /// con `en_transaccion` aún en false y sí reconecta.
    fn con_reintento<T: Send>(
        &self,
        mut operacion: impl FnMut(&mut Motor) -> DbResult<T> + Send,
    ) -> DbResult<T> {
        let mut interior = self.interior.borrow_mut();
        match ejecutar_operacion(&mut interior.motor, &mut operacion) {
            Ok(valor) => Ok(valor),
            Err(error) => {
                let reconectar = matches!(interior.motor, Motor::Postgres(_))
                    && !interior.en_transaccion
                    && matches!(&error, DbError::Postgres(e) if e.is_closed());
                if !reconectar {
                    return Err(error);
                }
                let url = interior
                    .url_postgres
                    .clone()
                    .expect("motor Postgres con su URL guardada");
                match conectar_postgres(&url) {
                    Ok(cliente) => {
                        eprintln!("postgres: conexión cerrada, reconectado; reintentando");
                        interior.motor = Motor::Postgres(Box::new(ClientePostgres(Some(cliente))));
                        ejecutar_operacion(&mut interior.motor, &mut operacion)
                    }
                    Err(_) => Err(error),
                }
            }
        }
    }

    /// INSERT/UPDATE/DELETE: devuelve filas afectadas.
    fn execute(&self, sql: &str, parametros: Vec<Valor>) -> DbResult<u64> {
        self.con_reintento(|motor| ejecutar_en(motor, sql, &parametros))
    }

    /// INSERT en una tabla con `id` generado: devuelve ese id
    /// (`last_insert_rowid` en SQLite, `RETURNING id` en Postgres).
    fn insertar(&self, sql: &str, parametros: Vec<Valor>) -> DbResult<i64> {
        self.con_reintento(|motor| insertar_en(motor, sql, &parametros))
    }

    /// Varias sentencias sin parámetros (esquema, PRAGMAs).
    fn execute_batch(&self, sql: &str) -> DbResult<()> {
        self.con_reintento(|motor| lote_en(motor, sql))
    }

    fn consultar(&self, sql: &str, parametros: &[Valor]) -> DbResult<Vec<Fila>> {
        self.con_reintento(|motor| consultar_en(motor, sql, parametros))
    }

    /// Primera fila o `DbError::SinFilas` (ver `Opcional`).
    fn query_row<T>(
        &self,
        sql: &str,
        parametros: Vec<Valor>,
        mut mapear: impl FnMut(&Fila) -> DbResult<T>,
    ) -> DbResult<T> {
        let filas = self.consultar(sql, &parametros)?;
        let fila = filas.into_iter().next().ok_or(DbError::SinFilas)?;
        mapear(&fila)
    }

    fn prepare(&self, sql: &str) -> DbResult<Preparada<'_>> {
        Ok(Preparada {
            conexion: self,
            sql: sql.to_owned(),
        })
    }

    /// Abre transacción sobre la conexión única. El `Transaccion`
    /// resultante se usa como `&Conexion` (Deref) y hay que llamar
    /// a `commit`; soltarlo sin commit hace ROLLBACK.
    fn unchecked_transaction(&self) -> DbResult<Transaccion<'_>> {
        self.execute("BEGIN", params![])?;
        self.interior.borrow_mut().en_transaccion = true;
        Ok(Transaccion {
            conexion: self,
            confirmada: false,
        })
    }
}

/// Consulta preparada en el sentido de rusqlite, pero sin preparar de
/// verdad: guarda el SQL y `query_map` lo ejecuta y mapea las filas.
/// Devuelve un iterador de `DbResult<T>` para que el `.collect()`
/// de cada función siga funcionando tal cual.
struct Preparada<'a> {
    conexion: &'a Conexion,
    sql: String,
}

impl Preparada<'_> {
    fn query_map<T>(
        &self,
        parametros: Vec<Valor>,
        mut mapear: impl FnMut(&Fila) -> DbResult<T>,
    ) -> DbResult<std::vec::IntoIter<DbResult<T>>> {
        let filas = self.conexion.consultar(&self.sql, &parametros)?;
        let mapeadas: Vec<DbResult<T>> =
            filas.iter().map(|fila| mapear(fila)).collect();
        Ok(mapeadas.into_iter())
    }
}

struct Transaccion<'a> {
    conexion: &'a Conexion,
    confirmada: bool,
}

impl std::ops::Deref for Transaccion<'_> {
    type Target = Conexion;

    fn deref(&self) -> &Conexion {
        self.conexion
    }
}

impl Transaccion<'_> {
    fn commit(mut self) -> DbResult<()> {
        // Marcar antes de ejecutar: si el COMMIT falla (conexión
        // muerta), el Drop no debe intentar un ROLLBACK sobre una
        // transacción que ya no existe.
        self.confirmada = true;
        let resultado = self.conexion.execute("COMMIT", params![]);
        self.conexion.interior.borrow_mut().en_transaccion = false;
        resultado.map(|_| ())
    }
}

impl Drop for Transaccion<'_> {
    fn drop(&mut self) {
        if !self.confirmada {
            let _ = self.conexion.execute("ROLLBACK", params![]);
            self.conexion.interior.borrow_mut().en_transaccion = false;
        }
    }
}

/// `?1, ?2, ...` (dialecto común de este módulo) -> `$1, $2, ...`
/// de Postgres. Un `?` sin número no se usa en este módulo; si
/// apareciera, se numera en orden de aparición. Ojo: no distingue
/// `?` dentro de literales de texto; el SQL de aquí no los lleva.
fn traducir_placeholders(sql: &str) -> String {
    let mut salida = String::with_capacity(sql.len());
    let mut caracteres = sql.chars().peekable();
    let mut siguiente_sin_numero = 0usize;
    while let Some(caracter) = caracteres.next() {
        if caracter != '?' {
            salida.push(caracter);
            continue;
        }
        let mut numero = String::new();
        while let Some(digito) = caracteres.peek() {
            if digito.is_ascii_digit() {
                numero.push(*digito);
                caracteres.next();
            } else {
                break;
            }
        }
        if numero.is_empty() {
            siguiente_sin_numero += 1;
            numero = siguiente_sin_numero.to_string();
        }
        salida.push('$');
        salida.push_str(&numero);
    }
    salida
}

fn valor_a_sqlite(valor: &Valor) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match valor {
        Valor::NuloEntero | Valor::NuloTexto | Valor::NuloBytes => Value::Null,
        Valor::Entero(v) => Value::Integer(*v),
        Valor::Texto(v) => Value::Text(v.clone()),
        Valor::Booleano(v) => Value::Integer(*v as i64),
        Valor::Bytes(v) => Value::Blob(v.clone()),
    }
}

/// Parámetro Postgres con su tipo concreto: el NULL también va
/// tipado (`Option::<i64>::None` etc.), porque el servidor infiere
/// el tipo de cada `$N` y un NULL sin tipo no se puede enviar.
fn valor_a_postgres(
    valor: &Valor,
) -> Box<dyn postgres::types::ToSql + Sync> {
    match valor {
        Valor::NuloEntero => Box::new(Option::<i64>::None),
        Valor::NuloTexto => Box::new(Option::<String>::None),
        Valor::NuloBytes => Box::new(Option::<Vec<u8>>::None),
        Valor::Entero(v) => Box::new(*v),
        Valor::Texto(v) => Box::new(v.clone()),
        Valor::Booleano(v) => Box::new(*v),
        Valor::Bytes(v) => Box::new(v.clone()),
    }
}

fn parametros_postgres(
    parametros: &[Valor],
) -> Vec<Box<dyn postgres::types::ToSql + Sync>> {
    parametros.iter().map(valor_a_postgres).collect()
}

fn ejecutar_en(motor: &mut Motor, sql: &str, parametros: &[Valor]) -> DbResult<u64> {
    match motor {
        Motor::Sqlite(conexion) => {
            let valores: Vec<rusqlite::types::Value> =
                parametros.iter().map(valor_a_sqlite).collect();
            let afectadas =
                conexion.execute(sql, rusqlite::params_from_iter(valores))?;
            Ok(afectadas as u64)
        }
        Motor::Postgres(cliente) => {
            let cajas = parametros_postgres(parametros);
            let referencias: Vec<&(dyn postgres::types::ToSql + Sync)> =
                cajas.iter().map(|caja| &**caja).collect();
            let sql_pg = traducir_placeholders(sql);
            Ok(cliente.execute(sql_pg.as_str(), &referencias[..])?)
        }
    }
}

fn insertar_en(motor: &mut Motor, sql: &str, parametros: &[Valor]) -> DbResult<i64> {
    if matches!(motor, Motor::Sqlite(_)) {
        ejecutar_en(motor, sql, parametros)?;
        return match motor {
            Motor::Sqlite(conexion) => Ok(conexion.last_insert_rowid()),
            Motor::Postgres(_) => unreachable!("el motor no cambia al insertar"),
        };
    }
    match motor {
        Motor::Postgres(cliente) => {
            let cajas = parametros_postgres(parametros);
            let referencias: Vec<&(dyn postgres::types::ToSql + Sync)> =
                cajas.iter().map(|caja| &**caja).collect();
            let sql_pg = format!("{} RETURNING id", traducir_placeholders(sql));
            let fila = cliente.query_one(sql_pg.as_str(), &referencias[..])?;
            Ok(fila.try_get::<usize, i64>(0)?)
        }
        Motor::Sqlite(_) => unreachable!("el motor no cambia al insertar"),
    }
}

fn lote_en(motor: &mut Motor, sql: &str) -> DbResult<()> {
    match motor {
        Motor::Sqlite(conexion) => Ok(conexion.execute_batch(sql)?),
        Motor::Postgres(cliente) => Ok(cliente.batch_execute(sql)?),
    }
}

fn consultar_en(motor: &mut Motor, sql: &str, parametros: &[Valor]) -> DbResult<Vec<Fila>> {
    match motor {
        Motor::Sqlite(conexion) => {
            let mut stmt = conexion.prepare(sql)?;
            let columnas = stmt.column_count();
            let valores: Vec<rusqlite::types::Value> =
                parametros.iter().map(valor_a_sqlite).collect();
            let mut filas = stmt.query(rusqlite::params_from_iter(valores))?;
            let mut salida = Vec::new();
            while let Some(fila) = filas.next()? {
                let mut valores_fila = Vec::with_capacity(columnas);
                for indice in 0..columnas {
                    valores_fila.push(match fila.get_ref(indice)? {
                        rusqlite::types::ValueRef::Null => Valor::NuloTexto,
                        rusqlite::types::ValueRef::Integer(v) => Valor::Entero(v),
                        rusqlite::types::ValueRef::Real(v) => {
                            return Err(DbError::Otro(format!(
                                "columna REAL inesperada: {v}"
                            )))
                        }
                        rusqlite::types::ValueRef::Text(v) => {
                            Valor::Texto(String::from_utf8_lossy(v).into_owned())
                        }
                        rusqlite::types::ValueRef::Blob(v) => Valor::Bytes(v.to_vec()),
                    });
                }
                salida.push(Fila {
                    valores: valores_fila,
                });
            }
            Ok(salida)
        }
        Motor::Postgres(cliente) => {
            let cajas = parametros_postgres(parametros);
            let referencias: Vec<&(dyn postgres::types::ToSql + Sync)> =
                cajas.iter().map(|caja| &**caja).collect();
            let sql_pg = traducir_placeholders(sql);
            let filas = cliente.query(sql_pg.as_str(), &referencias[..])?;
            let mut salida = Vec::with_capacity(filas.len());
            for fila in &filas {
                let mut valores_fila = Vec::with_capacity(fila.columns().len());
                for (indice, columna) in fila.columns().iter().enumerate() {
                    valores_fila.push(valor_desde_postgres(fila, indice, columna)?);
                }
                salida.push(Fila {
                    valores: valores_fila,
                });
            }
            Ok(salida)
        }
    }
}

/// Lee una columna Postgres según su tipo declarado. Solo aparecen
/// los tipos del esquema (`BIGINT`, `TEXT`, `BOOLEAN`, `BYTEA`) y
/// los de expresiones (`COUNT(*)` -> int8, `EXISTS`/`IS NOT NULL`
/// -> bool); cualquier otro es un error claro, no un silencio.
fn valor_desde_postgres(
    fila: &postgres::Row,
    indice: usize,
    columna: &postgres::Column,
) -> DbResult<Valor> {
    use postgres::types::Type;
    let tipo = columna.type_();
    if *tipo == Type::BOOL {
        Ok(match fila.try_get::<usize, Option<bool>>(indice)? {
            Some(v) => Valor::Booleano(v),
            None => Valor::NuloEntero,
        })
    } else if *tipo == Type::INT8 {
        Ok(match fila.try_get::<usize, Option<i64>>(indice)? {
            Some(v) => Valor::Entero(v),
            None => Valor::NuloEntero,
        })
    } else if *tipo == Type::INT4 {
        Ok(match fila.try_get::<usize, Option<i32>>(indice)? {
            Some(v) => Valor::Entero(v as i64),
            None => Valor::NuloEntero,
        })
    } else if *tipo == Type::INT2 {
        Ok(match fila.try_get::<usize, Option<i16>>(indice)? {
            Some(v) => Valor::Entero(v as i64),
            None => Valor::NuloEntero,
        })
    } else if *tipo == Type::TEXT || *tipo == Type::VARCHAR || *tipo == Type::BPCHAR {
        Ok(match fila.try_get::<usize, Option<String>>(indice)? {
            Some(v) => Valor::Texto(v),
            None => Valor::NuloTexto,
        })
    } else if *tipo == Type::BYTEA {
        Ok(match fila.try_get::<usize, Option<Vec<u8>>>(indice)? {
            Some(v) => Valor::Bytes(v),
            None => Valor::NuloBytes,
        })
    } else {
        Err(DbError::Otro(format!(
            "tipo Postgres no soportado en la columna {}: {tipo:?}",
            columna.name()
        )))
    }
}

/// Quita de la connection string los parámetros que el crate
/// `postgres` no entiende y Neon a veces añade (`channel_binding`,
/// `options` con el endpoint para SNI). Sin ellos Neon acepta la
/// conexión igual: el host ya va en la URL y `sslmode=require` se
/// conserva tal cual. No toca usuario/contraseña/host ni el resto
/// de parámetros.
fn limpiar_url_postgres(url: &str) -> String {
    let Some((base, consulta)) = url.split_once('?') else {
        return url.to_owned();
    };
    let conservados: Vec<&str> = consulta
        .split('&')
        .filter(|parametro| {
            let clave = parametro.split('=').next().unwrap_or("");
            clave != "channel_binding" && clave != "options"
        })
        .collect();
    if conservados.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", conservados.join("&"))
    }
}

fn conectar_postgres(url: &str) -> Result<postgres::Client, String> {
    let url = url.to_owned();
    std::thread::Builder::new()
        .name("postgres-connect".to_owned())
        .spawn(move || conectar_postgres_en_hilo(&url))
        .map_err(|e| format!("no se pudo iniciar hilo de conexión a Postgres: {e}"))?
        .join()
        .map_err(|_| "el hilo de conexión a Postgres terminó inesperadamente".to_owned())?
}

fn conectar_postgres_en_hilo(url: &str) -> Result<postgres::Client, String> {
    let mut config: postgres::Config = limpiar_url_postgres(url)
        .parse()
        .map_err(|e: postgres::Error| format!("DATABASE_URL no válida: {e}"))?;
    config.connect_timeout(Duration::from_secs(5));
    let tls = native_tls::TlsConnector::builder()
        .build()
        .map_err(|e| format!("no se pudo preparar TLS para Postgres: {e}"))?;
    config
        .connect(postgres_native_tls::MakeTlsConnector::new(tls))
        .map_err(|e| format!("no se pudo conectar a Postgres: {e}"))
}

/// Al arrancar, Neon puede estar despertando (compute dormido por
/// inactividad): se reintenta con backoff acotado (8 intentos,
/// esperas de 1, 2, 4 y 5 s) en vez de colgar o fallar a la primera.
fn conectar_postgres_con_reintentos(url: &str) -> Result<postgres::Client, String> {
    let mut espera = Duration::from_secs(1);
    let mut ultimo_error = String::new();
    for intento in 1..=8 {
        match conectar_postgres(url) {
            Ok(cliente) => return Ok(cliente),
            Err(error) => {
                ultimo_error = error;
                if intento < 8 {
                    eprintln!(
                        "postgres: intento {intento} falló ({ultimo_error});                          reintentando en {} s",
                        espera.as_secs()
                    );
                    std::thread::sleep(espera);
                    espera = (espera * 2).min(Duration::from_secs(5));
                }
            }
        }
    }
    Err(format!(
        "Postgres no respondió tras 8 intentos: {ultimo_error}"
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        conectar_postgres, ejecutar_en_hilo_postgres, soltar_fuera_de_runtime, Motor,
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct DetectaRuntime(Arc<AtomicBool>);

    impl Drop for DetectaRuntime {
        fn drop(&mut self) {
            self.0.store(
                tokio::runtime::Handle::try_current().is_ok(),
                Ordering::SeqCst,
            );
        }
    }

    #[tokio::test]
    async fn conectar_postgres_desde_runtime_tokio_no_panic() {
        let resultado = conectar_postgres("postgres://postgres:postgres@127.0.0.1:1/chatfriend");

        let error = match resultado {
            Ok(_) => panic!("la conexión de prueba no debería estar disponible"),
            Err(error) => error,
        };
        assert!(error.starts_with("no se pudo conectar a Postgres:"));
    }

    #[tokio::test]
    async fn cliente_postgres_se_suelta_fuera_del_runtime_tokio() {
        let dentro_de_runtime = Arc::new(AtomicBool::new(true));
        soltar_fuera_de_runtime(
            DetectaRuntime(Arc::clone(&dentro_de_runtime)),
            "test-postgres-close",
        );

        assert!(!dentro_de_runtime.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn operaciones_postgres_se_ejecutan_fuera_del_runtime_tokio() {
        let mut motor = Motor::Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        let dentro_de_runtime = Arc::new(AtomicBool::new(true));
        let estado = Arc::clone(&dentro_de_runtime);
        let mut operacion = move |_: &mut Motor| {
            estado.store(
                tokio::runtime::Handle::try_current().is_ok(),
                Ordering::SeqCst,
            );
            Ok(())
        };

        assert!(ejecutar_en_hilo_postgres(&mut motor, &mut operacion).is_ok());
        assert!(!dentro_de_runtime.load(Ordering::SeqCst));
    }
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
/// Columnas de una tabla según `PRAGMA table_info`; vacío si no existe.
/// Solo SQLite: en Postgres el esquema se crea completo de una vez
/// (ver `crear_esquema_postgres`). `tabla` siempre es un literal
/// interno, nunca entrada del usuario.
fn columnas_tabla(db: &Conexion, tabla: &str) -> DbResult<Vec<String>> {
    let filas = db.consultar(&format!("PRAGMA table_info({tabla})"), &[])?;
    filas.iter().map(|fila| fila.get::<String>(1)).collect()
}

/// Crea/actualiza el esquema del motor que toque. Idempotente: se
/// llama en cada arranque. En Postgres además siembra nada: el admin
/// de entorno lo asegura `main.rs` después, igual que en SQLite.
pub fn crear_esquema(db: &Conexion) -> DbResult<()> {
    if db.es_postgres() {
        return crear_esquema_postgres(db);
    }
    crear_esquema_sqlite(db)
}

/// Esquema Postgres completo. Es el mismo modelo que el de SQLite con
/// los tipos de Postgres: ids `BIGINT ... AS IDENTITY` (los parámetros
/// de la capa viajan como `i64`), booleanos `BOOLEAN`, foto de perfil
/// y blobs `BYTEA`. Todo `IF NOT EXISTS` y columnas aditivas con
/// `ADD COLUMN IF NOT EXISTS`, para que arrancar contra una BD ya en
/// uso no pierda nada. Las migraciones versionadas de
/// `servidor/migraciones/` (Flyway) reflejan este mismo esquema: si
/// cambias una tabla aquí, añade su migración allí (y al revés).
fn crear_esquema_postgres(db: &Conexion) -> DbResult<()> {
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS usuarios (
            id             BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            nombre         TEXT NOT NULL UNIQUE,
            clave_hash     TEXT NOT NULL,
            codigo_publico TEXT,
            estado         TEXT NOT NULL DEFAULT 'pendiente',
            es_admin       BOOLEAN NOT NULL DEFAULT FALSE,
            clave_publica  TEXT,
            foto_perfil    BYTEA,
            creado_en      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sesiones (
            token      TEXT PRIMARY KEY,
            usuario_id BIGINT NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS salas (
            id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            nombre     TEXT NOT NULL,
            codigo     TEXT NOT NULL UNIQUE,
            creado_por BIGINT NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sala_miembros (
            sala_id    BIGINT NOT NULL REFERENCES salas(id),
            usuario_id BIGINT NOT NULL REFERENCES usuarios(id),
            PRIMARY KEY (sala_id, usuario_id)
        );

        CREATE TABLE IF NOT EXISTS invitaciones_registro (
            id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            codigo     TEXT NOT NULL UNIQUE,
            creada_por BIGINT NOT NULL REFERENCES usuarios(id),
            usado_por  BIGINT REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL,
            usado_en   TEXT
        );

        CREATE TABLE IF NOT EXISTS amistades (
            id              BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            solicitante_id  BIGINT NOT NULL REFERENCES usuarios(id),
            destinatario_id BIGINT NOT NULL REFERENCES usuarios(id),
            estado          TEXT NOT NULL DEFAULT 'pendiente',
            creado_en       TEXT NOT NULL,
            UNIQUE (solicitante_id, destinatario_id)
        );

        CREATE TABLE IF NOT EXISTS archivos (
            id           BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            autor_id     BIGINT NOT NULL REFERENCES usuarios(id),
            sala_id      BIGINT REFERENCES salas(id),
            dm_para      BIGINT REFERENCES usuarios(id),
            nombre_disco TEXT NOT NULL UNIQUE,
            tamano       BIGINT NOT NULL,
            creado_en    TEXT NOT NULL,
            datos        BYTEA
        );

        CREATE TABLE IF NOT EXISTS mensajes (
            id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            sala_id    BIGINT REFERENCES salas(id),
            dm_para    BIGINT REFERENCES usuarios(id),
            autor_id   BIGINT NOT NULL REFERENCES usuarios(id),
            tipo       TEXT NOT NULL,
            archivo_id BIGINT REFERENCES archivos(id),
            creado_en  TEXT NOT NULL,
            expira_en  TEXT
        );

        CREATE TABLE IF NOT EXISTS copias_mensaje (
            mensaje_id      BIGINT NOT NULL REFERENCES mensajes(id) ON DELETE CASCADE,
            destinatario_id BIGINT NOT NULL REFERENCES usuarios(id),
            iv              TEXT NOT NULL,
            ciphertext      TEXT NOT NULL,
            entregado_en    TEXT,
            leido_en        TEXT,
            PRIMARY KEY (mensaje_id, destinatario_id)
        );

        CREATE TABLE IF NOT EXISTS permisos_descarga (
            usuario_id     BIGINT NOT NULL REFERENCES usuarios(id),
            conversacion   TEXT NOT NULL,
            permitir       BOOLEAN NOT NULL DEFAULT FALSE,
            actualizado_en TEXT NOT NULL,
            PRIMARY KEY (usuario_id, conversacion)
        );

        CREATE TABLE IF NOT EXISTS eventos (
            id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            sala_id    BIGINT REFERENCES salas(id),
            dm_para    BIGINT REFERENCES usuarios(id),
            fecha_hora TEXT NOT NULL,
            creado_por BIGINT NOT NULL REFERENCES usuarios(id),
            creado_en  TEXT NOT NULL,
            avisado    BOOLEAN NOT NULL DEFAULT FALSE
        );

        CREATE TABLE IF NOT EXISTS copias_evento (
            evento_id       BIGINT NOT NULL REFERENCES eventos(id) ON DELETE CASCADE,
            destinatario_id BIGINT NOT NULL REFERENCES usuarios(id),
            iv              TEXT NOT NULL,
            ciphertext      TEXT NOT NULL,
            PRIMARY KEY (evento_id, destinatario_id)
        );

        -- Columnas aditivas por si la BD viene de un esquema anterior
        -- (p. ej. creada por una migración vieja): nacen en NULL o con
        -- su defecto y nadie pierde datos.
        ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS codigo_publico TEXT;
        ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS estado TEXT NOT NULL DEFAULT 'pendiente';
        ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS es_admin BOOLEAN NOT NULL DEFAULT FALSE;
        ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS clave_publica TEXT;
        ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS foto_perfil BYTEA;
        ALTER TABLE archivos ADD COLUMN IF NOT EXISTS datos BYTEA;
        ALTER TABLE mensajes ADD COLUMN IF NOT EXISTS expira_en TEXT;
        ALTER TABLE copias_mensaje ADD COLUMN IF NOT EXISTS entregado_en TEXT;
        ALTER TABLE copias_mensaje ADD COLUMN IF NOT EXISTS leido_en TEXT;
        ALTER TABLE eventos ADD COLUMN IF NOT EXISTS avisado BOOLEAN NOT NULL DEFAULT FALSE;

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
        CREATE INDEX IF NOT EXISTS idx_mensajes_expira_en
            ON mensajes(expira_en);
        CREATE INDEX IF NOT EXISTS idx_copias_mensaje_destinatario
            ON copias_mensaje(destinatario_id);
        CREATE INDEX IF NOT EXISTS idx_eventos_sala ON eventos(sala_id, fecha_hora);
        CREATE INDEX IF NOT EXISTS idx_copias_evento_destinatario
            ON copias_evento(destinatario_id);
        ",
    )?;
    rellenar_codigos_publicos(db)
}

/// `codigo_publico` único para cada usuario que no tenga (BD recién
/// migrada o tocada a mano). En el flujo normal todos nacen con él.
fn rellenar_codigos_publicos(db: &Conexion) -> DbResult<()> {
    let sin_codigo: Vec<i64> = {
        let filas = db.consultar(
            "SELECT id FROM usuarios
              WHERE codigo_publico IS NULL OR codigo_publico = ''",
            &[],
        )?;
        filas
            .iter()
            .map(|fila| fila.get::<i64>(0))
            .collect::<DbResult<Vec<i64>>>()?
    };
    for usuario_id in sin_codigo {
        let codigo = generar_codigo_publico_unico(db)?;
        db.execute(
            "UPDATE usuarios SET codigo_publico = ?1 WHERE id = ?2",
            params![codigo, usuario_id],
        )?;
    }
    Ok(())
}

fn crear_esquema_sqlite(db: &Conexion) -> DbResult<()> {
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
    rellenar_codigos_publicos(db)?;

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
            creado_en    TEXT NOT NULL,
            datos        BLOB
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
    // --- Blobs en BD (v0.6.0): migración aditiva de `archivos.datos`.
    // En SQLite el blob sigue en disco y la columna queda NULL; existe
    // para que el esquema sea el mismo que en Postgres, donde sí
    // guarda el blob cifrado (BYTEA).
    let columnas_archivos = columnas_tabla(db, "archivos")?;
    if !columnas_archivos.iter().any(|c| c == "datos") {
        db.execute_batch("ALTER TABLE archivos ADD COLUMN datos BLOB")?;
    }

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

fn usuario_desde_fila(row: &Fila) -> DbResult<Usuario> {
    Ok(Usuario {
        id: row.get(0)?,
        nombre: row.get(1)?,
        // Tras la migración siempre hay código; el defecto solo protege
        // ante una BD tocada a mano.
        codigo_publico: row.get::<Option<String>>(2)?.unwrap_or_default(),
        estado: row.get(3)?,
        es_admin: row.get::<i64>(4)? != 0,
        clave_publica: row.get(5)?,
        tiene_foto: row.get::<i64>(6)? != 0,
    })
}

/// ¿Ya hay un usuario con ese nombre? (sin distinguir mayúsculas)
pub fn nombre_en_uso(db: &Conexion, nombre: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE LOWER(nombre) = LOWER(?1))",
        params![nombre],
        |row| row.get::<bool>(0),
    )
}

pub fn contar_usuarios(db: &Conexion) -> DbResult<i64> {
    db.query_row("SELECT COUNT(*) FROM usuarios", params![], |row| row.get(0))
}

pub fn codigo_publico_en_uso(db: &Conexion, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE codigo_publico = ?1)",
        params![codigo],
        |row| row.get::<bool>(0),
    )
}

/// Genera un `codigo_publico` tipo `CF-7K2QX9` que no esté en uso.
pub fn generar_codigo_publico_unico(db: &Conexion) -> DbResult<String> {
    loop {
        let codigo = format!("CF-{}", generar_codigo_aleatorio(6));
        if !codigo_publico_en_uso(db, &codigo)? {
            return Ok(codigo);
        }
    }
}

pub fn crear_usuario(
    db: &Conexion,
    nombre: &str,
    clave_hash: &str,
    codigo_publico: &str,
    estado: &str,
    es_admin: bool,
) -> DbResult<Usuario> {
    let id = db.insertar(
        "INSERT INTO usuarios
             (nombre, clave_hash, codigo_publico, estado, es_admin, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            nombre,
            clave_hash,
            codigo_publico,
            estado,
            es_admin,
            ahora_iso()
        ],
    )?;
    let usuario = usuario_por_id(db, id)?;
    Ok(usuario.expect("usuario recién creado"))
}

/// Usuario y hash de su clave, para verificar el login.
/// Busca sin distinguir mayúsculas.
pub fn buscar_credenciales(
    db: &Conexion,
    nombre: &str,
) -> DbResult<Option<(Usuario, String)>> {
    db.query_row(
        &format!(
            "SELECT {COLUMNAS_USUARIO}, clave_hash FROM usuarios
             WHERE LOWER(nombre) = LOWER(?1)"
        ),
        params![nombre],
        |row| Ok((usuario_desde_fila(row)?, row.get::<String>(7)?)),
    )
    .optional()
}

pub fn usuario_por_id(db: &Conexion, usuario_id: i64) -> DbResult<Option<Usuario>> {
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
    db: &Conexion,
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
pub fn listar_usuarios(db: &Conexion) -> DbResult<Vec<Usuario>> {
    let mut stmt = db.prepare(&format!(
        "SELECT {COLUMNAS_USUARIO} FROM usuarios ORDER BY id ASC"
    ))?;
    let filas = stmt.query_map(params![], usuario_desde_fila)?;
    filas.collect()
}

/// Cambia el estado y devuelve el usuario actualizado (`None` si no existe).
pub fn actualizar_estado(
    db: &Conexion,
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
    db: &Conexion,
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
    db: &Conexion,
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
pub fn borrar_foto_perfil(db: &Conexion, usuario_id: i64) -> DbResult<Option<Usuario>> {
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
pub fn obtener_foto_perfil(db: &Conexion, usuario_id: i64) -> DbResult<Option<Vec<u8>>> {
    let foto: Option<Option<Vec<u8>>> = db
        .query_row(
            "SELECT foto_perfil FROM usuarios WHERE id = ?1",
            params![usuario_id],
            |row| row.get::<Option<Vec<u8>>>(0),
        )
        .optional()?;
    Ok(foto.flatten())
}

/// Promueve a admin+aprobado al usuario con ese nombre (sin distinguir
/// mayúsculas). Para el arranque con `ADMIN_USUARIO`. Devuelve si existía.
pub fn promover_admin_por_nombre(db: &Conexion, nombre: &str) -> DbResult<bool> {
    let cambios = db.execute(
        "UPDATE usuarios SET es_admin = TRUE, estado = 'aprobado'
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
    db: &Conexion,
    nombre: &str,
    clave_hash: &str,
) -> DbResult<bool> {
    let cambios = db.execute(
        "UPDATE usuarios
            SET clave_hash = ?1, es_admin = TRUE, estado = 'aprobado'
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

pub fn crear_sesion(db: &Conexion, usuario_id: i64, token: &str) -> DbResult<()> {
    db.execute(
        "INSERT INTO sesiones (token, usuario_id, creado_en) VALUES (?1, ?2, ?3)",
        params![token, usuario_id, ahora_iso()],
    )?;
    Ok(())
}

/// Borra todas las sesiones de un usuario (al desactivarlo/rechazarlo:
/// sus tokens dejan de valer al instante).
pub fn borrar_sesiones_de_usuario(db: &Conexion, usuario_id: i64) -> DbResult<()> {
    db.execute(
        "DELETE FROM sesiones WHERE usuario_id = ?1",
        params![usuario_id],
    )?;
    Ok(())
}

pub fn usuario_por_token(db: &Conexion, token: &str) -> DbResult<Option<Usuario>> {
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
pub fn invitacion_codigo_existe(db: &Conexion, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM invitaciones_registro WHERE codigo = ?1)",
        params![codigo],
        |row| row.get::<bool>(0),
    )
}

/// ¿El código existe y aún no se ha usado?
pub fn invitacion_disponible(db: &Conexion, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM invitaciones_registro
                        WHERE codigo = ?1 AND usado_por IS NULL)",
        params![codigo],
        |row| row.get::<bool>(0),
    )
}

pub fn crear_invitacion(
    db: &Conexion,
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
    db: &Conexion,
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

fn amistad_desde_fila(row: &Fila) -> DbResult<Amistad> {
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
pub fn amistad_entre(db: &Conexion, a: i64, b: i64) -> DbResult<Option<Amistad>> {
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

pub fn son_amigos(db: &Conexion, a: i64, b: i64) -> DbResult<bool> {
    if a == b {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM amistades
                        WHERE estado = 'aceptada'
                          AND ((solicitante_id = ?1 AND destinatario_id = ?2)
                            OR (solicitante_id = ?2 AND destinatario_id = ?1)))",
        params![a, b],
        |row| row.get::<bool>(0),
    )
}

pub fn crear_solicitud_amistad(
    db: &Conexion,
    solicitante_id: i64,
    destinatario_id: i64,
) -> DbResult<i64> {
    db.insertar(
        "INSERT INTO amistades (solicitante_id, destinatario_id, estado, creado_en)
         VALUES (?1, ?2, 'pendiente', ?3)",
        params![solicitante_id, destinatario_id, ahora_iso()],
    )
}

pub fn solicitud_por_id(db: &Conexion, solicitud_id: i64) -> DbResult<Option<Amistad>> {
    db.query_row(
        &format!("{SELECT_AMISTAD} WHERE id = ?1"),
        params![solicitud_id],
        amistad_desde_fila,
    )
    .optional()
}

pub fn aceptar_solicitud(db: &Conexion, solicitud_id: i64) -> DbResult<()> {
    db.execute(
        "UPDATE amistades SET estado = 'aceptada' WHERE id = ?1",
        params![solicitud_id],
    )?;
    Ok(())
}

pub fn borrar_solicitud(db: &Conexion, solicitud_id: i64) -> DbResult<()> {
    db.execute("DELETE FROM amistades WHERE id = ?1", params![solicitud_id])?;
    Ok(())
}

/// Borra la relación entre dos usuarios (amistad o solicitud pendiente).
/// Devuelve si había algo que borrar.
pub fn borrar_amistad_entre(db: &Conexion, a: i64, b: i64) -> DbResult<bool> {
    let cambios = db.execute(
        "DELETE FROM amistades
          WHERE (solicitante_id = ?1 AND destinatario_id = ?2)
             OR (solicitante_id = ?2 AND destinatario_id = ?1)",
        params![a, b],
    )?;
    Ok(cambios > 0)
}

/// Amigos aceptados de un usuario (con su clave pública, para cifrarles).
pub fn amigos_de(db: &Conexion, usuario_id: i64) -> DbResult<Vec<Usuario>> {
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
pub fn ids_amigos(db: &Conexion, usuario_id: i64) -> DbResult<Vec<i64>> {
    let mut stmt = db.prepare(
        "SELECT CASE WHEN solicitante_id = ?1 THEN destinatario_id
                     ELSE solicitante_id END
           FROM amistades
          WHERE estado = 'aceptada'
            AND (solicitante_id = ?1 OR destinatario_id = ?1)",
    )?;
    let filas = stmt.query_map(params![usuario_id], |row| row.get::<i64>(0))?;
    filas.collect()
}

fn solicitudes_con_usuario(
    db: &Conexion,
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
                codigo_publico: row.get::<Option<String>>(3)?.unwrap_or_default(),
                estado: row.get(4)?,
                es_admin: row.get::<i64>(5)? != 0,
                clave_publica: row.get(6)?,
                tiene_foto: row.get::<i64>(7)? != 0,
            },
        })
    })?;
    filas.collect()
}

/// Solicitudes pendientes que le han llegado a un usuario.
pub fn solicitudes_recibidas(
    db: &Conexion,
    usuario_id: i64,
) -> DbResult<Vec<SolicitudConUsuario>> {
    solicitudes_con_usuario(db, usuario_id, true)
}

/// Solicitudes pendientes que un usuario ha enviado.
pub fn solicitudes_enviadas(
    db: &Conexion,
    usuario_id: i64,
) -> DbResult<Vec<SolicitudConUsuario>> {
    solicitudes_con_usuario(db, usuario_id, false)
}

// ---------------------------------------------------------------------------
// Salas y miembros
// ---------------------------------------------------------------------------

pub fn codigo_sala_en_uso(db: &Conexion, codigo: &str) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM salas WHERE codigo = ?1)",
        params![codigo],
        |row| row.get::<bool>(0),
    )
}

/// Crea la sala y deja al creador como miembro.
pub fn crear_sala(
    db: &Conexion,
    nombre: &str,
    codigo: &str,
    creado_por: i64,
) -> DbResult<Sala> {
    let tx = db.unchecked_transaction()?;
    let id = tx.insertar(
        "INSERT INTO salas (nombre, codigo, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4)",
        params![nombre, codigo, creado_por, ahora_iso()],
    )?;
    let sala = Sala {
        id,
        nombre: nombre.to_owned(),
        codigo: codigo.to_owned(),
    };
    agregar_miembro(&tx, sala.id, creado_por)?;
    tx.commit()?;
    Ok(sala)
}

pub fn sala_por_codigo(db: &Conexion, codigo: &str) -> DbResult<Option<Sala>> {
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

pub fn sala_existe(db: &Conexion, sala_id: i64) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM salas WHERE id = ?1)",
        params![sala_id],
        |row| row.get::<bool>(0),
    )
}

pub fn es_miembro(db: &Conexion, sala_id: i64, usuario_id: i64) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sala_miembros
                       WHERE sala_id = ?1 AND usuario_id = ?2)",
        params![sala_id, usuario_id],
        |row| row.get::<bool>(0),
    )
}

/// Añade un miembro; si ya lo era, no hace nada (unirse dos veces no es
/// error). Comprobar-e-insertar en vez de `INSERT OR IGNORE` /
/// `ON CONFLICT`, que difieren entre SQLite y Postgres.
pub fn agregar_miembro(db: &Conexion, sala_id: i64, usuario_id: i64) -> DbResult<()> {
    if !es_miembro(db, sala_id, usuario_id)? {
        db.execute(
            "INSERT INTO sala_miembros (sala_id, usuario_id) VALUES (?1, ?2)",
            params![sala_id, usuario_id],
        )?;
    }
    Ok(())
}

pub fn salas_de_usuario(db: &Conexion, usuario_id: i64) -> DbResult<Vec<Sala>> {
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
pub fn miembros_ids(db: &Conexion, sala_id: i64) -> DbResult<Vec<i64>> {
    let mut stmt = db.prepare("SELECT usuario_id FROM sala_miembros WHERE sala_id = ?1")?;
    let filas = stmt.query_map(params![sala_id], |row| row.get::<i64>(0))?;
    filas.collect()
}

/// Miembros de una sala con su `Usuario` completo (incluida la clave
/// pública: el cliente la necesita para cifrar la copia de cada uno).
pub fn miembros(db: &Conexion, sala_id: i64) -> DbResult<Vec<Usuario>> {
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
    row: &Fila,
    solicitante_id: i64,
) -> DbResult<MensajeCifrado> {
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
    db: &Conexion,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    autor_id: i64,
    tipo: &str,
    archivo_id: Option<i64>,
    copias: &[CopiaEntrada],
    expira_en: Option<&str>,
) -> DbResult<MensajeCifrado> {
    let tx = db.unchecked_transaction()?;
    let mensaje_id = tx.insertar(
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
    db: &Conexion,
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
    db: &Conexion,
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
    db: &Conexion,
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
fn estado_de_mensaje(db: &Conexion, mensaje_id: i64) -> DbResult<Option<EstadoMensaje>> {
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
    db: &Conexion,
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
    db: &Conexion,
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
    db: &Conexion,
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

fn archivo_desde_fila(row: &Fila) -> DbResult<Archivo> {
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

/// Registra un archivo cifrado. `datos` lleva el blob cuando el
/// motor es Postgres (persiste en `archivos.datos`, BYTEA); en
/// SQLite viene `None` y el blob vive en disco como `nombre_disco`
/// (que se sigue generando y guardando en ambos motores: es la
/// clave de limpieza y no revela nada del contenido).
pub fn insertar_archivo(
    db: &Conexion,
    autor_id: i64,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    nombre_disco: &str,
    tamano: i64,
    datos: Option<&[u8]>,
) -> DbResult<Archivo> {
    let id = db.insertar(
        "INSERT INTO archivos
             (autor_id, sala_id, dm_para, nombre_disco, tamano, creado_en, datos)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![autor_id, sala_id, dm_para, nombre_disco, tamano, ahora_iso(), datos],
    )?;
    let archivo = obtener_archivo(db, id)?;
    Ok(archivo.expect("archivo recién insertado"))
}

/// Blob cifrado guardado en BD (solo Postgres), si lo hay. La
/// autorización la comprueba `main.rs` antes de servirlo; si viene
/// `None`, el blob está en disco (`nombre_disco`).
pub fn obtener_datos_archivo(
    db: &Conexion,
    archivo_id: i64,
) -> DbResult<Option<Vec<u8>>> {
    let datos: Option<Option<Vec<u8>>> = db
        .query_row(
            "SELECT datos FROM archivos WHERE id = ?1",
            params![archivo_id],
            |row| row.get::<Option<Vec<u8>>>(0),
        )
        .optional()?;
    Ok(datos.flatten())
}

pub fn obtener_archivo(db: &Conexion, archivo_id: i64) -> DbResult<Option<Archivo>> {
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
    db: &Conexion,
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
        |row| row.get::<bool>(0),
    )
}

/// Borra el registro de un archivo (limpieza si falla crear su mensaje;
/// el blob en disco lo borra `main.rs`).
pub fn borrar_archivo(db: &Conexion, archivo_id: i64) -> DbResult<()> {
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
pub fn limpiar_mensajes_expirados(db: &Conexion) -> DbResult<Vec<MensajeExpirado>> {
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
            let filas = stmt.query_map(params![id], |row| row.get::<i64>(0))?;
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
                |row| row.get::<bool>(0),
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
    row: &Fila,
    solicitante_id: i64,
) -> DbResult<EventoCifrado> {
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
    db: &Conexion,
    sala_id: Option<i64>,
    dm_para: Option<i64>,
    creado_por: i64,
    fecha_hora: &str,
    copias: &[CopiaEntrada],
) -> DbResult<EventoCifrado> {
    let tx = db.unchecked_transaction()?;
    let evento_id = tx.insertar(
        "INSERT INTO eventos (sala_id, dm_para, fecha_hora, creado_por, creado_en)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![sala_id, dm_para, fecha_hora, creado_por, ahora_iso()],
    )?;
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
    db: &Conexion,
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
    db: &Conexion,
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
    db: &Conexion,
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

fn evento_base_desde_fila(row: &Fila) -> DbResult<EventoBase> {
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
pub fn obtener_evento(db: &Conexion, evento_id: i64) -> DbResult<Option<EventoBase>> {
    db.query_row(
        &format!("{SELECT_EVENTO_BASE} WHERE id = ?1"),
        params![evento_id],
        evento_base_desde_fila,
    )
    .optional()
}

/// Borra un evento y todas sus copias.
pub fn borrar_evento(db: &Conexion, evento_id: i64) -> DbResult<()> {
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
pub fn eventos_sin_avisar(db: &Conexion) -> DbResult<Vec<EventoBase>> {
    let mut stmt = db.prepare(&format!(
        "{SELECT_EVENTO_BASE} WHERE avisado = FALSE ORDER BY fecha_hora ASC"
    ))?;
    let filas = stmt.query_map(params![], evento_base_desde_fila)?;
    filas.collect()
}

/// Copias de un evento (para difundir el recordatorio personalizado:
/// cada destinatario recibe la suya, nadie recibe la de otro).
pub fn copias_de_evento(db: &Conexion, evento_id: i64) -> DbResult<Vec<CopiaEntrada>> {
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

pub fn marcar_evento_avisado(db: &Conexion, evento_id: i64) -> DbResult<()> {
    db.execute(
        "UPDATE eventos SET avisado = TRUE WHERE id = ?1",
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
    db: &Conexion,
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
                      s.codigo AS codigo, FALSE AS tiene_foto,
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
           ) AS conversaciones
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
            tiene_foto: row.get::<i64>(4)? != 0,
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
    db: &Conexion,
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
    db: &Conexion,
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
        params![usuario_id, conversacion, permitir, ahora_iso()],
    )?;
    Ok(())
}

/// ¿Hay ya algún admin en la BD? (para no dar admin a registros nuevos)
pub fn hay_admin(db: &Conexion) -> DbResult<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM usuarios WHERE es_admin = TRUE)",
        params![],
        |row| row.get::<bool>(0),
    )
}
