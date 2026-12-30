package com.diego.mensajeria

/*
 * Foreground service de llamada: mantiene vivo el proceso (y el micrófono)
 * mientras hay una llamada WebRTC y la app pasa a segundo plano. Sin esto,
 * Android puede matar el proceso o cortar el acceso al micrófono.
 *
 * DÓNDE VA (tras generar el proyecto Android):
 *   1. Desde app/:  npm run android:init      (o: cargo tauri android init)
 *      Eso crea src-tauri/gen/android/ con el proyecto Gradle.
 *   2. Copia este archivo a:
 *        src-tauri/gen/android/app/src/main/java/com/diego/mensajeria/CallForegroundService.kt
 *      (el paquete coincide con el identifier com.diego.mensajeria; si Tauri
 *      generó otro paquete en MainActivity.kt, ajusta el `package` de arriba).
 *   3. Añade los permisos y la declaración del servicio de
 *      AndroidManifest-permisos.xml (en esta misma carpeta) al
 *      src-tauri/gen/android/app/src/main/AndroidManifest.xml.
 *   4. Pide RECORD_AUDIO y POST_NOTIFICATIONS en runtime antes de llamar
 *      (el WebView lo hace vía getUserMedia si el manifest declara el
 *      permiso y Tauri concede la petición; POST_NOTIFICATIONS hay que
 *      pedirlo explícitamente en Android 13+).
 *
 * QUÉ FALTA CONECTAR (honesto): nadie llama todavía a start()/stop().
 * El JS ya invoca los comandos Tauri start_call_service/stop_call_service
 * (src/main.js → puenteServicioLlamada) y esos comandos existen en
 * src-tauri/src/lib.rs, pero por ahora solo loguean. Falta el puente
 * Rust→Kotlin: lo limpio es un plugin Tauri propio cuyo lado Kotlin llame
 *   CallForegroundService.start(context) / .stop(context)
 * y que los comandos Rust deleguen en él. Alternativa: JNI directo desde
 * Rust (crates `jni` + `ndk-context`) lanzando el Intent de este servicio.
 *
 * Nota: el servicio NO captura audio; solo da al proceso el estatus de
 * foreground con tipo "microphone" para que el WebView siga usando el
 * micrófono en segundo plano. El audio lo sigue llevando WebRTC en el JS.
 */

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat

class CallForegroundService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        crearCanal()
        val notificacion = construirNotificacion()

        // Android 14+ exige declarar el tipo al arrancar en foreground;
        // debe coincidir con android:foregroundServiceType="microphone"
        // del manifest y requiere RECORD_AUDIO concedido + FOREGROUND_SERVICE_MICROPHONE.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICACION_ID,
                notificacion,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            )
        } else {
            startForeground(NOTIFICACION_ID, notificacion)
        }

        adquirirWakeLock()
        // Si el sistema mata el servicio, que lo recree mientras dure la llamada.
        return START_STICKY
    }

    override fun onDestroy() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        super.onDestroy()
    }

    private fun crearCanal() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CANAL_ID) != null) return
        val canal = NotificationChannel(
            CANAL_ID,
            "Llamadas",
            NotificationManager.IMPORTANCE_LOW // sin sonido: solo presencia
        ).apply {
            description = "Llamada de audio en curso"
            setShowBadge(false)
        }
        manager.createNotificationChannel(canal)
    }

    private fun construirNotificacion(): Notification {
        // Tocar la notificación vuelve a la app (MainActivity de Tauri).
        val abrirApp = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pending = PendingIntent.getActivity(
            this, 0, abrirApp,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CANAL_ID)
            .setContentTitle("Llamada en curso")
            .setContentText("Mensajería está usando el micrófono")
            .setSmallIcon(android.R.drawable.sym_call_outgoing)
            .setContentIntent(pending)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .build()
    }

    private fun adquirirWakeLock() {
        if (wakeLock?.isHeld == true) return
        val power = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = power.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "mensajeria:llamada"
        ).apply {
            setReferenceCounted(false)
            // Tope de seguridad: 2 h; stop() lo libera antes al colgar.
            acquire(2 * 60 * 60 * 1000L)
        }
    }

    companion object {
        private const val CANAL_ID = "llamadas"
        private const val NOTIFICACION_ID = 1001

        /** Llamar al conectar la llamada (desde el plugin/puente). */
        fun start(context: Context) {
            val intent = Intent(context, CallForegroundService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        /** Llamar al colgar (desde el plugin/puente). */
        fun stop(context: Context) {
            context.stopService(Intent(context, CallForegroundService::class.java))
        }
    }
}
