//! Backend Rust mínimo de Mensajería (Tauri 2).
//!
//! Toda la lógica (REST + WebSocket + WebRTC) vive en el frontend
//! (`app/src/main.js`), que habla directo con el servidor. Aquí solo van:
//!  - el plugin opener (abrir/descargar adjuntos en el navegador del sistema),
//!  - el plugin notification (avisos del sistema con la app viva;
//!    sin FCM no hay avisos con la app cerrada),
//!  - los comandos puente para el foreground service de llamada en Android.
//!
//! Audio en segundo plano (Android) — estado honesto:
//! `start_call_service` / `stop_call_service` todavía NO arrancan el servicio
//! nativo: solo registran la intención. Falta conectar el puente Rust→Kotlin.
//! El servicio ya está escrito en `app/android-fuente/CallForegroundService.kt`
//! (con instrucciones de dónde va tras `cargo tauri android init` y el snippet
//! de permisos para el AndroidManifest). Para conectarlo hay dos rutas:
//!  1. Plugin Tauri propio (recomendada): `tauri plugin new` genera el lado
//!     Kotlin con acceso a la Activity; desde ahí se llama
//!     `CallForegroundService.start(context)` / `.stop(context)` y estos
//!     comandos delegan al plugin.
//!  2. JNI directo desde aquí con el crate `jni` + `ndk-context` para obtener
//!     el `Context` y lanzar el Intent del servicio.
//! Mientras tanto el JS ya invoca estos comandos al iniciar/terminar llamada,
//! así que conectar el puente no requiere tocar el frontend.

/// Arranca (a futuro) el foreground service de micrófono para que Android no
/// mate el audio de la llamada cuando la app pasa a segundo plano.
#[tauri::command]
fn start_call_service() {
    // TODO(android): delegar al plugin/servicio Kotlin (ver nota del módulo).
    eprintln!("[mensajeria] start_call_service: puente nativo aún no conectado");
}

/// Detiene (a futuro) el foreground service de llamada.
#[tauri::command]
fn stop_call_service() {
    // TODO(android): delegar al plugin/servicio Kotlin (ver nota del módulo).
    eprintln!("[mensajeria] stop_call_service: puente nativo aún no conectado");
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            start_call_service,
            stop_call_service
        ])
        .run(tauri::generate_context!())
        .expect("error al ejecutar la aplicación Tauri");
}
