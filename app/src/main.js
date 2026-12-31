"use strict";
/*
 * Chatfriend — frontend vanilla (sin frameworks ni build step).
 *
 * Acceso limitado (invitación o aprobación del admin), amigos por ID
 * CF-XXXXXX, chats privados 1 a 1 y grupos, todo con cifrado de extremo a
 * extremo (ver crypto.js): el servidor solo guarda copias cifradas por
 * destinatario y nunca ve texto plano ni archivos en claro. La multimedia
 * se descifra en memoria y solo se ve en el visor interno: no hay descarga,
 * ni abrir fuera, ni guardar en galería.
 *
 * Contrato con el servidor:
 *   Auth    POST /api/registro {nombre, clave, codigo_invitacion?}
 *           POST /api/login {nombre, clave} · GET /api/yo
 *           POST /api/clave-publica {clave_publica}
 *   Admin   POST /api/admin/invitaciones · GET /api/admin/usuarios
 *           POST /api/admin/usuarios/{id}/aprobar|rechazar|desactivar|activar
 *   Amigos  GET /api/usuarios/buscar?codigo=CF-XXXXXX
 *           POST /api/amigos/solicitar {codigo_publico} · GET /api/amigos
 *           POST /api/amigos/{solicitud_id}/aceptar|rechazar
 *           DELETE /api/amigos/{usuario_id}
 *   Chats   GET /api/conversaciones (DM + grupos, por actividad; la UI
 *           los separa en pestañas Chats y Grupos)
 *   Foto    POST /api/foto-perfil {foto_base64|null} (JPEG ≤512px; NO
 *           va cifrada E2EE, solo la ven uno mismo y amigos aceptados)
 *           GET /api/usuarios/{id}/foto (Bearer; 404 si no es amigo)
 *           POST /api/salas {nombre} · POST /api/salas/unirse {codigo}
 *           GET /api/salas/{id}/miembros
 *   Mens.   GET|POST /api/salas/{id}/mensajes · GET|POST /api/dm/{id}/mensajes
 *           POST {copias:[{destinatario_id, iv, ciphertext}]}
 *   Arch.   POST /api/salas/{id}/archivos · POST /api/dm/{id}/archivos
 *           (multipart: "archivo" = blob cifrado, "copias" = JSON)
 *           GET /api/archivos/{id} (Bearer) -> blob cifrado
 *   Eventos GET|POST /api/salas/{id}/eventos · GET|POST /api/dm/{id}/eventos
 *           POST {fecha_hora, copias} · DELETE /api/eventos/{id}
 *   WS      /ws?token=  → {tipo:"entrar_sala",sala_id} {tipo:"senal",para,sala_id,datos}
 *           ← mensaje | presencia | senal | evento | recordatorio |
 *             amistad | presencia_amigos | error
 *
 * Plaintexts (JSON, siempre cifrados): texto {texto};
 * archivo {tipo:"archivo", mime, nombre, claveArchivoB64, ivArchivoB64,
 *   esNotaVoz?, duracion?}; ubicacion {tipo:"ubicacion", lat, lng};
 * evento {titulo, descripcion}. Efímeros: expira_en dentro del plaintext
 * y como metadato del envío para que el servidor borre al vencer.
 * Contextos AAD: "sala:{id}", "dm:{min}:{max}",
 * "evento:sala:{id}", "evento:dm:{min}:{max}".
 *
 * La única parte nativa es el puente de llamada en segundo plano
 * (start_call_service / stop_call_service en src-tauri/src/lib.rs).
 */

// ───────────────────────── Estado ─────────────────────────

// Servidor fijo de la app: no hay campo de URL en la interfaz ni se
// guarda en localStorage. Para cambiar de servidor se edita esta línea.
const SERVIDOR = "https://chatfriend-vkob.onrender.com";

// Versión de esta compilación. Debe coincidir con "version" en
// app/src-tauri/tauri.conf.json: súbela en cada release o la
// actualización automática no detectará la versión nueva.
const VERSION_APP = "0.5.0";


const LS = {
  token: "mensajeria.token",
  usuario: "mensajeria.usuario",
};

const estado = {
  servidor: SERVIDOR,
  token: localStorage.getItem(LS.token) || null,
  usuario: JSON.parse(localStorage.getItem(LS.usuario) || "null"),
  // Usuario propio: {id, nombre, codigo_publico, estado, es_admin, clave_publica, tiene_foto}
  // Otros usuarios llegan en vista reducida: {id, nombre, clave_publica, tiene_foto}
  // (sin su código CF: nadie ve el ID de otro si no se lo compartió).
  miClavePublica: null,   // JWK string de este dispositivo
  miHuella: "",
  seccion: "chats",       // chats | grupos | amigos | perfil | admin
  conversaciones: [],     // [{tipo:"dm"|"grupo", id, nombre, codigo, tiene_foto, en_linea, ultimo_mensaje_en}]
  amigosDatos: { amigos: [], recibidas: [], enviadas: [] },
  usuariosAdmin: [],
  conversacion: null,     // {modo:"sala", sala, miembros} | {modo:"dm", amigo}
  mensajesVistos: new Set(),
  colaPintado: Promise.resolve(),
  eventos: [],            // eventos de la conversación abierta (ya descifrados al pintar)
  presencia: [],          // [{id, nombre}] amigos en línea en el grupo abierto
  registroClaves: {},     // usuarioId -> {huellaActual, claveActual, claves[], verificada, cambioSinVerificar}
  ultimoBuscado: null,    // {usuario, relacion}
  ws: null,
  wsReintentoMs: 1000,
  wsCierreManual: false,
  modoAuth: "login",      // "login" | "registro"
  visorUrl: null,         // blob URL del visor (se revoca al cerrar)
  urlsPreview: new Set(), // blob URLs de vistas previas (se revocan al salir)
  efimeroSegundos: 0,     // 0 = normal; >0 mensajes nuevos se borran solos
  eventoCercano: null,    // {evento, plano} próximo <24h para el banner
  enLinea: false,         // WS abierto (o navegador en línea sin WS aún)
  colaEnvio: [],          // mensajes de texto escritos sin conexión
  procesandoCola: false,
  reintentoColaMs: 2000,
  temporizadorCola: null,
  conversacionesCargadas: false, // primera carga (skeleton hasta entonces)
  amigosCargados: false,
  adminCargado: false,
  permisoDescarga: null, // {mi_permiso, todos, faltan, propietarios}
  visorActual: null,     // {mensaje, plano} en el visor
};

const $ = (id) => document.getElementById(id);

function el(tag, clase, texto) {
  const nodo = document.createElement(tag);
  if (clase) nodo.className = clase;
  if (texto != null) nodo.textContent = texto; // textContent: nunca inyecta HTML
  return nodo;
}

function toast(texto, claseExtra) {
  const t = el("div", "toast" + (claseExtra ? " " + claseExtra : ""), texto);
  t.title = "Toca o desliza para cerrar";
  $("toasts").appendChild(t);
  let cerrado = false;
  const cerrar = (dx, dy) => {
    if (cerrado) return;
    cerrado = true;
    clearTimeout(temporizador);
    t.classList.remove("arrastrando");
    t.classList.add("saliendo");
    // Sale en la dirección del gesto (o hacia abajo si fue un toque).
    t.style.transform = Math.abs(dx || 0) >= Math.abs(dy || 0) && dx
      ? "translateX(" + (dx > 0 ? 120 : -120) + "%)"
      : "translateY(24px)";
    t.style.opacity = "0";
    setTimeout(() => t.remove(), 230);
  };
  const temporizador = setTimeout(() => cerrar(0, 1), 6000);
  // Deslizar con el dedo (o el ratón) para quitarlo; un toque también.
  let arrastre = null;
  t.addEventListener("pointerdown", (e) => {
    arrastre = { id: e.pointerId, x: e.clientX, y: e.clientY, dx: 0, dy: 0 };
    t.classList.add("arrastrando");
    try { t.setPointerCapture(e.pointerId); } catch { /* sin captura: igual funciona */ }
  });
  t.addEventListener("pointermove", (e) => {
    if (!arrastre || e.pointerId !== arrastre.id) return;
    arrastre.dx = e.clientX - arrastre.x;
    arrastre.dy = Math.max(0, e.clientY - arrastre.y); // solo hacia abajo
    t.style.transform = "translate(" + arrastre.dx + "px," + arrastre.dy + "px)";
    const avance = Math.min(1, Math.max(Math.abs(arrastre.dx) / 140, arrastre.dy / 90));
    t.style.opacity = String(1 - avance * 0.7);
  });
  const soltar = (e) => {
    if (!arrastre || e.pointerId !== arrastre.id) return;
    const { dx, dy } = arrastre;
    arrastre = null;
    if (Math.abs(dx) > 56 || dy > 40) { cerrar(dx, dy); return; }
    if (Math.abs(dx) < 6 && dy < 6) { cerrar(0, 1); return; } // toque = cerrar
    // No alcanzó el umbral: vuelve a su sitio.
    t.classList.remove("arrastrando");
    t.style.transform = "";
    t.style.opacity = "";
  };
  t.addEventListener("pointerup", soltar);
  t.addEventListener("pointercancel", soltar);
}

/**
 * Botón (o etiqueta-botón) en estado de carga: spinner + texto,
 * deshabilitado. Devuelve la función para restaurarlo. Si ya estaba
 * cargando devuelve una restauración vacía (no se pisa a sí mismo).
 */
function ponerCargando(botonEl, texto) {
  if (!botonEl || botonEl.classList.contains("cargando")) return () => {};
  const htmlOriginal = botonEl.innerHTML;
  const estabaDeshabilitado = !!botonEl.disabled;
  botonEl.classList.add("cargando");
  botonEl.disabled = true;
  botonEl.setAttribute("aria-busy", "true");
  botonEl.replaceChildren(el("span", "spinner"));
  if (texto) botonEl.appendChild(el("span", null, texto));
  return () => {
    botonEl.classList.remove("cargando");
    botonEl.disabled = estabaDeshabilitado;
    botonEl.removeAttribute("aria-busy");
    botonEl.innerHTML = htmlOriginal;
  };
}

/** Filas skeleton discretas mientras llega la primera carga de una lista. */
function pintarSkeleton(lista, filas) {
  if (!lista) return;
  lista.replaceChildren();
  for (let i = 0; i < (filas || 4); i++) {
    const li = el("li", "skeleton");
    li.setAttribute("aria-hidden", "true");
    li.appendChild(el("span", "skeleton-avatar"));
    const info = el("div", "sala-info");
    info.appendChild(el("span", "skeleton-linea ancha"));
    info.appendChild(el("span", "skeleton-linea corta"));
    li.appendChild(info);
    lista.appendChild(li);
  }
}

function mostrarError(id, mensaje) {
  const nodo = $(id);
  nodo.textContent = mensaje || "";
  nodo.hidden = !mensaje;
}

function guardarSesion() {
  if (estado.token) localStorage.setItem(LS.token, estado.token);
  else localStorage.removeItem(LS.token);
  if (estado.usuario) localStorage.setItem(LS.usuario, JSON.stringify(estado.usuario));
  else localStorage.removeItem(LS.usuario);
}

// ───────────────── Caché local (acceso sin internet) ─────────────────
// Con sesión guardada la app entra directo aunque el servidor no
// responda: lista de conversaciones, amigos y últimos mensajes ya
// descifrados viven en localStorage por usuario. Al reconectar se
// refresca todo desde el servidor. Los mensajes escritos sin
// conexión quedan en cola y se envían solos al volver la red.

function claveCache(tipo, extra) {
  return "chatfriend.cache." + tipo + "." +
    (estado.usuario ? estado.usuario.id : "?") + (extra ? "." + extra : "");
}
function guardarCache(tipo, valor, extra) {
  try { localStorage.setItem(claveCache(tipo, extra), JSON.stringify(valor)); }
  catch { /* almacenamiento lleno: la caché es prescindible */ }
}
function leerCache(tipo, extra) {
  try { return JSON.parse(localStorage.getItem(claveCache(tipo, extra)) || "null"); }
  catch { return null; }
}
function claveConvCache(conv) {
  if (!conv) return null;
  return conv.modo === "sala" ? "sala" + conv.sala.id : "dm" + conv.amigo.id;
}
/** Foto serializable de la conversación para la cola de envío. */
function fotoConversacion(conv) {
  if (!conv) return null;
  return conv.modo === "sala"
    ? { modo: "sala", sala: { id: conv.sala.id, nombre: conv.sala.nombre, codigo: conv.sala.codigo } }
    : { modo: "dm", amigo: { id: conv.amigo.id, nombre: conv.amigo.nombre,
        clave_publica: conv.amigo.clave_publica || null,
        tiene_foto: !!conv.amigo.tiene_foto, en_linea: !!conv.amigo.en_linea } };
}
function mismaConversacion(a, b) {
  if (!a || !b || a.modo !== b.modo) return false;
  return a.modo === "sala" ? a.sala.id === b.sala.id : a.amigo.id === b.amigo.id;
}

/** Indicador discreto de conexión (banner + punto de la barra). */
function pintarConexion() {
  const enLinea = estado.enLinea && navigator.onLine !== false;
  const banner = $("banner-sin-conexion");
  if (banner) banner.hidden = enLinea || !estado.usuario;
  $("estado-conexion").classList.toggle("ok", enLinea);
}
function fijarEnLinea(valor) {
  estado.enLinea = !!valor;
  pintarConexion();
  if (estado.enLinea) procesarColaEnvio();
}

// ───────────────── Cola de envío sin conexión ─────────────────

function cargarColaEnvio() {
  estado.colaEnvio = leerCache("cola") || [];
}
function guardarColaEnvio() {
  guardarCache("cola", estado.colaEnvio);
}
function encolarTexto(texto) {
  return encolarPlano({ texto });
}
function encolarPlano(plano) {
  const item = {
    id: "local-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8),
    conv: fotoConversacion(estado.conversacion),
    texto: plano.texto || "",
    plano,
    efimeroSegundos: estado.efimeroSegundos || 0,
    creado_en: new Date().toISOString(),
  };
  estado.colaEnvio.push(item);
  guardarColaEnvio();
  pintarMensajePendiente(item);
  return item;
}
function pintarMensajePendiente(item) {
  if (!mismaConversacion(estado.conversacion, item.conv)) return;
  if (document.querySelector('[data-cola-id="' + item.id + '"]')) return;
  const burbuja = el("div", "mensaje propio pendiente" +
    (item.plano && item.plano.tipo === "sticker" ? " burbuja-sticker" : ""));
  burbuja.dataset.colaId = item.id;
  if (item.plano && item.plano.tipo === "sticker") {
    burbuja.appendChild(el("div", "sticker-emoji", item.plano.emoji || "🙂"));
  } else {
    burbuja.appendChild(el("div", "texto", item.texto));
  }
  const pie = el("div", "hora");
  const reloj = el("span", "reloj");
  reloj.appendChild(icono("timer", "chico"));
  pie.appendChild(reloj);
  pie.appendChild(el("span", null, "enviando…"));
  burbuja.appendChild(pie);
  $("mensajes").appendChild(burbuja);
  bajarChat(true);
}
function pintarPendientesDeConversacion() {
  for (const item of estado.colaEnvio) pintarMensajePendiente(item);
}
async function procesarColaEnvio() {
  if (estado.procesandoCola || !estado.token || !estado.colaEnvio.length) return;
  if (!estado.enLinea) return;
  estado.procesandoCola = true;
  try {
    while (estado.colaEnvio.length) {
      const item = estado.colaEnvio[0];
      try {
        await enviarPlanoCifrado(item.plano || { texto: item.texto },
          { conv: item.conv, efimeroSegundos: item.efimeroSegundos });
      } catch (e) {
        if (e.esRed) {
          // Sigue sin red: reintento con backoff (2s → 60s máx).
          clearTimeout(estado.temporizadorCola);
          estado.temporizadorCola =
            setTimeout(procesarColaEnvio, estado.reintentoColaMs);
          estado.reintentoColaMs = Math.min(estado.reintentoColaMs * 2, 60000);
          return;
        }
        // Error del servidor (ya no son amigos, etc.): no atascar la cola.
        toast("No se pudo enviar un mensaje en cola: " + e.message);
      }
      estado.colaEnvio.shift();
      guardarColaEnvio();
      const nodo = document.querySelector('[data-cola-id="' + item.id + '"]');
      if (nodo) nodo.remove();
    }
    estado.reintentoColaMs = 2000;
  } finally {
    estado.procesandoCola = false;
  }
}

// ───────────────── Notificaciones del sistema ─────────────────
// Sin FCM (decisión de Diego): solo se puede avisar con la app viva
// (abierta o en segundo plano sin que Android la mate). La vía buena
// en Android es el plugin de notificaciones de Tauri; la Notification
// API del WebView no funciona en Android (por eso antes no llegaba
// nada: solo había toast con la app abierta y Notification para
// recordatorios). Con la app cerrada no llega nada sin FCM: la
// solución real es el servicio persistente de la versión Kotlin.

async function pedirPermisoNotificaciones() {
  const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  if (invoke) {
    try {
      const concedido = await invoke("plugin:notification|is_permission_granted");
      if (!concedido) await invoke("plugin:notification|request_permission");
      return;
    } catch { /* sin plugin: probar la API web */ }
  }
  if ("Notification" in window && Notification.permission === "default") {
    Notification.requestPermission().catch(() => {});
  }
}

async function notificarSistema(titulo, cuerpo) {
  if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
  const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  if (invoke) {
    try {
      await invoke("plugin:notification|notify", {
        options: { title: titulo, body: cuerpo || "" },
      });
      return true;
    } catch { /* caer a la API web */ }
  }
  if ("Notification" in window && Notification.permission === "granted") {
    try { new Notification(titulo, { body: cuerpo || "" }); return true; }
    catch { /* WebView sin soporte */ }
  }
  return false;
}

/** Pitido corto para llamada entrante (si el WebView lo permite). */
function sonarTimbre() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const osc = ctx.createOscillator();
    const ganancia = ctx.createGain();
    osc.frequency.value = 880;
    ganancia.gain.setValueAtTime(0.12, ctx.currentTime);
    ganancia.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.7);
    osc.connect(ganancia).connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.7);
    osc.onended = () => ctx.close().catch(() => {});
  } catch { /* sin audio: queda la vibración */ }
}

function formatearHora(iso) {
  const f = new Date(iso);
  if (isNaN(f)) return "";
  const hoy = new Date();
  const mismoDia = f.toDateString() === hoy.toDateString();
  const hora = f.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit" });
  return mismoDia ? hora : f.toLocaleDateString("es-MX", { day: "numeric", month: "short" }) + " " + hora;
}

async function copiarTexto(texto, etiqueta) {
  try {
    await navigator.clipboard.writeText(texto);
    toast((etiqueta || "Copiado") + ": " + texto);
  } catch {
    toast((etiqueta || "Código") + ": " + texto); // sin portapapeles: al menos se ve
  }
}

function boton(texto, clase, alPulsar) {
  const b = el("button", "btn " + (clase || ""), texto);
  b.type = "button";
  b.addEventListener("click", alPulsar);
  return b;
}

// Iconos Material (SVG inline, sin red/CDN: funcionan sin conexión).
const ICONOS = {
  chat: "M20 2H4c-1.1 0-2 .9-2 2v18l4-4h14c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2z",
  account: "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 3c1.66 0 3 1.34 3 3s-1.34 3-3 3-3-1.34-3-3 1.34-3 3-3zm0 14.2c-2.5 0-4.71-1.28-6-3.22.03-1.99 4-3.08 6-3.08 1.99 0 5.97 1.09 6 3.08-1.29 1.94-3.5 3.22-6 3.22z",
  call: "M6.62 10.79c1.44 2.83 3.76 5.14 6.59 6.59l2.2-2.2c.27-.27.67-.36 1.02-.24 1.12.37 2.33.57 3.57.57.55 0 1 .45 1 1V20c0 .55-.45 1-1 1-9.39 0-17-7.61-17-17 0-.55.45-1 1-1h3.5c.55 0 1 .45 1 1 0 1.25.2 2.45.57 3.57.11.35.03.74-.25 1.02l-2.2 2.2z",
  shield: "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z",
  check: "M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z",
  timer: "M15 1H9v2h6V1zm-4 13h2V8h-2v6zm8.03-6.61l1.42-1.42c-.43-.51-.9-.99-1.41-1.41l-1.42 1.42C15.99 4.74 14.05 4 12 4c-4.97 0-9 4.03-9 9s4.02 9 9 9c4.97 0 9-4.03 9-9 0-2.05-.75-3.99-1.97-5.61zM12 20c-3.87 0-7-3.13-7-7s3.13-7 7-7 7 3.13 7 7-3.13 7-7 7z",
  photo: "M21 19V5c0-1.1-.9-2-2-2H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2zM8.5 13.5l2.5 3.01L14.5 12l4.5 6H5l3.5-4.5z",
  movie: "M18 4l2 4h-3l-2-4h-2l2 4h-3l-2-4H8l2 4H7L5 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V4h-4z",
  mic: "M12 14c1.66 0 3-1.34 3-3V5c0-1.66-1.34-3-3-3S9 3.34 9 5v6c0 1.66 1.34 3 3 3zm5.91-3c-.49 0-.9.36-.98.85C16.52 14.2 14.47 16 12 16s-4.52-1.8-4.93-4.15c-.08-.49-.49-.85-.98-.85-.61 0-1.09.54-1 1.14.49 3 2.89 5.35 5.91 5.78V20c0 .55.45 1 1 1s1-.45 1-1v-2.08c3.02-.43 5.42-2.78 5.91-5.78.1-.6-.39-1.14-1-1.14z",
  doc: "M14 2H6c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z",
  place: "M12 2C8.13 2 5 5.13 5 9c0 5.25 7 13 7 13s7-7.75 7-13c0-3.87-3.13-7-7-7zm0 9.5c-1.38 0-2.5-1.12-2.5-2.5s1.12-2.5 2.5-2.5 2.5 1.12 2.5 2.5-1.12 2.5-2.5 2.5z",
  event: "M17 12h-5v5h5v-5zM16 1v2H8V1H6v2H5c-1.11 0-1.99.9-1.99 2L3 19c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2h-1V1h-2zm3 18H5V8h14v11z",
  delete: "M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z",
  play: "M8 5v14l11-7z",
};
function icono(nombre, clase) {
  const s = el("span", "icono-svg-envoltura" + (clase ? " " + clase : ""));
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = '<svg class="icono-svg" viewBox="0 0 24 24" focusable="false"><path d="' +
    (ICONOS[nombre] || ICONOS.chat) + '"/></svg>';
  return s;
}
function botonIcono(nombreIcono, texto, clase, alPulsar) {
  const b = el("button", "btn con-icono " + (clase || ""));
  b.type = "button";
  b.appendChild(icono(nombreIcono, "chico"));
  b.appendChild(el("span", null, texto));
  b.addEventListener("click", alPulsar);
  return b;
}

const cacheFotos = new Map(); // usuarioId -> Promise<objectURL|null>

/**
 * Avatar con foto de perfil si la tiene (y el servidor nos deja verla:
 * solo amigos aceptados y uno mismo) y con la inicial como respaldo.
 * La foto se baja con el token; nunca hay URL pública.
 */
function avatarDe(nombre, usuarioId, tieneFoto) {
  const nodo = el("div", "sala-avatar", (nombre || "?").trim().charAt(0).toUpperCase());
  if (usuarioId != null && tieneFoto) {
    cargarFotoPerfil(usuarioId).then((url) => {
      if (!url || !nodo.isConnected) return;
      const img = document.createElement("img");
      img.alt = "";
      img.src = url;
      nodo.replaceChildren(img);
    }).catch(() => {});
  }
  return nodo;
}

function cargarFotoPerfil(usuarioId) {
  if (!cacheFotos.has(usuarioId)) {
    cacheFotos.set(usuarioId, (async () => {
      try {
        const resp = await fetch(
          estado.servidor + "/api/usuarios/" + usuarioId + "/foto",
          { headers: { Authorization: "Bearer " + estado.token } });
        if (!resp.ok) return null; // sin foto o no somos amigos: iniciales
        return URL.createObjectURL(await resp.blob());
      } catch {
        return null;
      }
    })());
  }
  return cacheFotos.get(usuarioId);
}

/** Olvida la foto cacheada de un usuario (al cambiar/quitar la propia). */
function invalidarFotoPerfil(usuarioId) {
  const previa = cacheFotos.get(usuarioId);
  cacheFotos.delete(usuarioId);
  if (previa) previa.then((url) => { if (url) URL.revokeObjectURL(url); }).catch(() => {});
}

/**
 * Icono de Perfil en el navbar inferior: la foto del usuario en miniatura
 * circular si tiene una; si no, el emoji normal. Reutiliza la caché de
 * blob URLs (cargarFotoPerfil). Se llama al entrar, al pintar el perfil
 * (cubre poner/cambiar/quitar foto) y al cerrar sesión.
 */
function pintarIconoPerfilNav() {
  const iconoNav = $("nav-perfil-icono");
  if (!iconoNav) return;
  const usuario = estado.usuario;
  if (!usuario || !usuario.tiene_foto) {
    iconoNav.replaceChildren(icono("account"));
    return;
  }
  const id = usuario.id;
  cargarFotoPerfil(id).then((url) => {
    // Si la sesión cambió mientras bajaba la foto, no pintar la vieja.
    if (!estado.usuario || estado.usuario.id !== id || !estado.usuario.tiene_foto) return;
    if (!url) { iconoNav.replaceChildren(icono("account")); return; }
    const img = document.createElement("img");
    img.className = "nav-foto";
    img.alt = "";
    img.src = url;
    iconoNav.replaceChildren(img);
  }).catch(() => {});
}

// ───────────────────────── REST ─────────────────────────

async function api(ruta, opciones = {}) {
  const headers = { ...(opciones.headers || {}) };
  if (estado.token) headers["Authorization"] = "Bearer " + estado.token;
  let body = opciones.body;
  if (body && !(body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  let resp;
  try {
    resp = await fetch(estado.servidor + ruta, { method: opciones.method || "GET", headers, body });
  } catch {
    const e = new Error("No se pudo conectar con el servidor.");
    e.esRed = true;
    throw e;
  }
  if (resp.status === 401 && estado.token) {
    cerrarSesion();
    const e = new Error("Tu sesión expiró. Inicia sesión de nuevo.");
    e.status = 401;
    throw e;
  }
  const datos = await resp.json().catch(() => null);
  if (!resp.ok) {
    const e = new Error((datos && (datos.error || datos.mensaje)) || ("Error " + resp.status));
    e.status = resp.status;
    throw e;
  }
  return datos;
}

/** Baja un blob cifrado (GET /api/archivos/{id}) con el token. */
async function bajarArchivoCifrado(archivoId, descargarFuera) {
  let resp;
  try {
    resp = await fetch(estado.servidor + "/api/archivos/" + archivoId +
      (descargarFuera ? "?descargar=1" : ""), {
      headers: { Authorization: "Bearer " + estado.token },
    });
  } catch {
    throw new Error("No se pudo conectar con el servidor.");
  }
  if (!resp.ok) {
    const datos = await resp.json().catch(() => null);
    throw new Error((datos && datos.error) ||
      ("No se pudo bajar el archivo (error " + resp.status + ")."));
  }
  return resp.arrayBuffer();
}

// ───────────────── Claves conocidas y huellas ─────────────────
// Guardamos, por servidor+usuario, la huella vista de cada persona y sus
// claves públicas conocidas. Sirve para dos cosas: avisar si la clave de un
// amigo CAMBIÓ desde la última vez (posible suplantación o cambio de
// teléfono) y poder descifrar mensajes viejos de quien ya no está en el
// grupo o cambió de clave.

function claveLSRegistro() {
  return "chatfriend.huellas." + estado.servidor + "." +
    (estado.usuario ? estado.usuario.id : "?");
}

function cargarRegistroClaves() {
  try {
    estado.registroClaves = JSON.parse(localStorage.getItem(claveLSRegistro()) || "{}");
  } catch {
    estado.registroClaves = {};
  }
}

function guardarRegistroClaves() {
  try {
    localStorage.setItem(claveLSRegistro(), JSON.stringify(estado.registroClaves));
  } catch { /* sin almacenamiento: las huellas viven solo esta sesión */ }
}

/**
 * Registra la clave pública vista de un usuario. Si es distinta de la
 * anterior, marca cambioSinVerificar (la UI muestra ⚠ hasta verificar).
 */
async function registrarClaveVista(usuario) {
  if (!usuario || !usuario.clave_publica || !estado.usuario) return;
  if (usuario.id === estado.usuario.id) return;
  let huella;
  try {
    huella = await Cripto.huellaDeClavePublica(usuario.clave_publica);
  } catch {
    return; // clave malformada: no registrar nada
  }
  const previo = estado.registroClaves[usuario.id];
  if (!previo) {
    estado.registroClaves[usuario.id] = {
      huellaActual: huella,
      claveActual: usuario.clave_publica,
      claves: [usuario.clave_publica],
      verificada: false,
      cambioSinVerificar: false,
    };
  } else if (previo.huellaActual !== huella) {
    previo.huellaActual = huella;
    previo.claveActual = usuario.clave_publica;
    if (!previo.claves.includes(usuario.clave_publica)) {
      previo.claves.push(usuario.clave_publica);
    }
    previo.verificada = false;
    previo.cambioSinVerificar = true;
  } else if (!previo.claves.includes(usuario.clave_publica)) {
    previo.claves.push(usuario.clave_publica);
  }
  guardarRegistroClaves();
}

async function registrarClavesVistas(usuarios) {
  for (const u of usuarios || []) await registrarClaveVista(u);
}

/** Claves públicas conocidas de un autor, la actual primero. */
function clavesConocidasDe(usuarioId) {
  const registro = estado.registroClaves[usuarioId];
  if (!registro) return [];
  const resto = registro.claves.filter((c) => c !== registro.claveActual);
  return [registro.claveActual, ...resto];
}

function marcarHuellaVerificada(usuarioId, nombre) {
  const registro = estado.registroClaves[usuarioId];
  if (!registro) return;
  registro.verificada = true;
  registro.cambioSinVerificar = false;
  guardarRegistroClaves();
  toast("Huella de " + nombre + " marcada como verificada. ✓");
  pintarAmigos();
}

/** ¿Dos JWK públicos representan la misma clave? (compara x/y) */
function mismaClave(jwkA, jwkB) {
  if (!jwkA || !jwkB) return false;
  try {
    const a = JSON.parse(jwkA);
    const b = JSON.parse(jwkB);
    return a.x === b.x && a.y === b.y;
  } catch {
    return jwkA === jwkB;
  }
}

// ───────────────────────── Vistas ─────────────────────────

function mostrarVista(nombre) {
  for (const v of ["auth", "espera", "principal", "sala"]) {
    $("vista-" + v).hidden = v !== nombre;
  }
}

const TITULOS_SECCION = { chats: "Chats", grupos: "Grupos", amigos: "Amigos", perfil: "Perfil", admin: "Admin" };

function cambiarSeccion(seccion) {
  estado.seccion = seccion;
  for (const s of ["chats", "grupos", "amigos", "perfil", "admin"]) {
    $("panel-" + s).hidden = s !== seccion;
  }
  document.querySelectorAll(".nav-btn").forEach((b) =>
    b.classList.toggle("activa", b.dataset.seccion === seccion));
  $("principal-titulo").textContent = TITULOS_SECCION[seccion];
  if (seccion === "chats" || seccion === "grupos") cargarConversaciones();
  if (seccion === "amigos") cargarAmigos();
  if (seccion === "perfil") pintarPerfil();
  if (seccion === "admin") cargarAdmin();
}

// ───────────────────────── Auth ─────────────────────────

function ponerModoAuth(modo) {
  estado.modoAuth = modo;
  $("tab-login").classList.toggle("activo", modo === "login");
  $("tab-registro").classList.toggle("activo", modo === "registro");
  $("auth-boton").textContent = modo === "login" ? "Entrar" : "Crear cuenta";
  $("auth-clave").autocomplete = modo === "login" ? "current-password" : "new-password";
  $("campo-invitacion").hidden = modo !== "registro";
  mostrarError("auth-error", "");
}

async function enviarAuth(evento) {
  evento.preventDefault();
  const nombre = $("auth-nombre").value.trim();
  const clave = $("auth-clave").value;
  const botonEnviar = $("auth-boton");
  const restaurarBoton = ponerCargando(botonEnviar,
    estado.modoAuth === "login" ? "Entrando…" : "Creando cuenta…");
  $("tab-login").disabled = true;
  $("tab-registro").disabled = true;
  mostrarError("auth-error", "");
  // Sin token viejo en la petición de login/registro.
  estado.token = null;
  estado.usuario = null;
  try {
    const ruta = estado.modoAuth === "login" ? "/api/login" : "/api/registro";
    const cuerpo = { nombre, clave };
    if (estado.modoAuth === "registro") {
      const invitacion = $("auth-invitacion").value.trim();
      if (invitacion) cuerpo.codigo_invitacion = invitacion;
    }
    const datos = await api(ruta, { method: "POST", body: cuerpo });
    estado.token = datos.token;
    estado.usuario = datos.usuario;
    guardarSesion();
    await entrarApp();
  } catch (e) {
    mostrarError("auth-error", e.message);
  } finally {
    restaurarBoton();
    $("tab-login").disabled = false;
    $("tab-registro").disabled = false;
  }
}

function cerrarSesion() {
  if (llamada.estado !== "libre") terminarLlamada(true);
  cerrarVisor();
  estado.token = null;
  estado.usuario = null;
  estado.conversacion = null;
  estado.conversaciones = [];
  estado.amigosDatos = { amigos: [], recibidas: [], enviadas: [] };
  estado.miClavePublica = null;
  estado.miHuella = "";
  estado.colaEnvio = [];
  estado.conversacionesCargadas = false;
  estado.amigosCargados = false;
  estado.adminCargado = false;
  estado.enLinea = false;
  pintarConexion();
  for (const id of [...cacheFotos.keys()]) invalidarFotoPerfil(id);
  pintarIconoPerfilNav();
  guardarSesion();
  desconectarWS();
  mostrarVista("auth");
  // La identidad de cifrado se queda en IndexedDB a propósito: si vuelves a
  // entrar en este dispositivo, tu historial sigue siendo descifrable.
}

/**
 * Punto de entrada tras login/registro o con sesión guardada.
 * Refresca /api/yo, deriva a la vista de espera si está pendiente y, si está
 * aprobado, asegura la identidad de cifrado y registra la clave pública.
 */
async function entrarApp() {
  const sesionAprobada = estado.token && estado.usuario &&
    estado.usuario.estado === "aprobado";
  if (estado.token && !sesionAprobada) {
    try {
      estado.usuario = await api("/api/yo");
      guardarSesion();
    } catch (e) {
      if (e.status === 401) return; // api() ya cerró sesión
      if (e.status === 403) {
        cerrarSesion();
        mostrarError("auth-error", e.message);
        return;
      }
      if (!estado.usuario) {
        mostrarVista("auth");
        mostrarError("auth-error", e.message);
        return;
      }
    }
  } else if (sesionAprobada) {
    // Acceso sin internet: entrar directo con la sesión guardada y
    // refrescar /api/yo en segundo plano. Si el token ya no vale,
    // api() cierra la sesión; si no hay red, no pasa nada.
    api("/api/yo").then((usuario) => {
      estado.usuario = usuario;
      guardarSesion();
      $("nav-admin").hidden = !usuario.es_admin;
      pintarIconoPerfilNav();
      prepararCripto().catch(() => {});
    }).catch(() => {});
  }
  if (!estado.usuario) {
    mostrarVista("auth");
    return;
  }

  if (estado.usuario.estado === "pendiente") {
    $("espera-nombre").textContent = estado.usuario.nombre;
    $("espera-codigo").textContent = estado.usuario.codigo_publico || "";
    mostrarError("espera-error", "");
    mostrarVista("espera");
    return; // sin WS ni cripto hasta estar aprobado
  }
  if (estado.usuario.estado !== "aprobado") {
    cerrarSesion();
    mostrarError("auth-error",
      "Tu cuenta está " + estado.usuario.estado + ". Habla con el administrador.");
    return;
  }

  try {
    await prepararCripto();
  } catch (e) {
    if (!e.esRed) {
      mostrarVista("auth");
      mostrarError("auth-error", e.message);
      return;
    }
    // Sin red y clave sin registrar aún: se entra igual (caché y cola);
    // el registro se reintenta al refrescar /api/yo.
  }

  cargarRegistroClaves();
  cargarColaEnvio();
  estado.conversaciones = leerCache("conversaciones") || [];
  const amigosCache = leerCache("amigos");
  if (amigosCache) estado.amigosDatos = amigosCache;
  $("nav-admin").hidden = !estado.usuario.es_admin;
  pintarIconoPerfilNav();
  mostrarVista("principal");
  pintarConexion();
  conectarWS();
  cambiarSeccion("chats");
  cargarAmigos(); // insignia de solicitudes + huellas
  buscarActualizacion(false); // aviso si hay versión nueva, en silencio si falla
  pedirPermisoNotificaciones();
}

/** Asegura identidad ECDH local y registra la clave pública si hace falta. */
async function prepararCripto() {
  const identidad = await Cripto.asegurarIdentidad(estado.servidor, estado.usuario.id);
  estado.miClavePublica = identidad.clavePublicaJwkString;
  estado.miHuella = identidad.huella;

  const registrada = estado.usuario.clave_publica;
  if (!mismaClave(registrada, estado.miClavePublica)) {
    try {
      estado.usuario = await api("/api/clave-publica", {
        method: "POST",
        body: { clave_publica: estado.miClavePublica },
      });
    } catch (e) {
      if (e.esRed) return; // offline: se registra al reconectar
      throw e;
    }
    guardarSesion();
    if (registrada && identidad.esNueva) {
      toast("Se creó una clave de cifrado nueva en este dispositivo. " +
        "Los mensajes anteriores no se podrán descifrar aquí.");
    } else if (registrada) {
      toast("La clave registrada era de otro dispositivo y se reemplazó " +
        "por la de este. Los mensajes cifrados para la otra clave no se " +
        "podrán leer aquí.");
    }
  }
}

async function comprobarEstado() {
  const botonComprobar = $("btn-comprobar-estado");
  const restaurarComprobar = ponerCargando(botonComprobar, "Comprobando…");
  mostrarError("espera-error", "");
  try {
    estado.usuario = await api("/api/yo");
    guardarSesion();
    if (estado.usuario.estado === "aprobado") {
      toast("¡Tu cuenta fue aprobada!");
      await entrarApp();
    } else if (estado.usuario.estado === "pendiente") {
      toast("Todavía pendiente de aprobación. Vuelve a intentarlo en un rato.");
    } else {
      cerrarSesion();
      mostrarError("auth-error",
        "Tu cuenta fue " + estado.usuario.estado + ". Habla con el administrador.");
    }
  } catch (e) {
    if (e.status !== 401) mostrarError("espera-error", e.message);
  } finally {
    restaurarComprobar();
  }
}

// ───────────────────────── Perfil ─────────────────────────

// ───────────────────── Actualización automática ─────────────────────
// Consulta GET /api/version en el servidor. Si anuncia una versión
// mayor con URL de descarga, ofrece bajar el APK en el navegador del
// sistema; Android lo instala encima porque va firmado con la misma
// llave. El chequeo al entrar es silencioso si algo falla; el botón
// de Perfil avisa el resultado siempre.

function compararVersiones(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}

async function buscarActualizacion(manual) {
  const boton = $("btn-buscar-actualizacion");
  const restaurarBoton = manual && boton ? ponerCargando(boton, "Buscando…") : () => {};
  try {
    const r = await fetch(SERVIDOR + "/api/version");
    if (!r.ok) throw new Error("El servidor respondió " + r.status + ".");
    const datos = await r.json();
    const hayNueva = datos && datos.version && datos.url_descarga &&
      compararVersiones(datos.version, VERSION_APP) > 0;
    if (hayNueva) {
      mostrarAvisoActualizacion(datos);
    } else if (manual) {
      toast("Ya tienes la versión más reciente (" + VERSION_APP + ").");
    }
  } catch (e) {
    if (manual) toast("No se pudo buscar actualización: " + e.message);
  } finally {
    restaurarBoton();
  }
}

function mostrarAvisoActualizacion(datos) {
  const tarjeta = $("tarjeta-actualizacion");
  if (!tarjeta) return;
  $("actualizacion-texto").textContent =
    "Hay una versión nueva: " + datos.version +
    " (tienes la " + VERSION_APP + ")." +
    (datos.notas ? " " + datos.notas : "");
  const boton = $("btn-descargar-actualizacion");
  boton.onclick = () => abrirEnNavegador(datos.url_descarga);
  tarjeta.hidden = false;
  toast("Hay una actualización disponible: versión " + datos.version + ".");
}

async function abrirEnNavegador(url) {
  try {
    const opener = window.__TAURI__ && window.__TAURI__.opener;
    if (opener && opener.openUrl) { await opener.openUrl(url); return; }
    throw new Error("sin plugin opener");
  } catch (e) {
    window.open(url, "_blank");
  }
}

function pintarPerfil() {
  if (!estado.usuario) return;
  pintarIconoPerfilNav();
  const avatar = $("perfil-avatar");
  avatar.replaceChildren();
  if (estado.usuario.tiene_foto) {
    cargarFotoPerfil(estado.usuario.id).then((url) => {
      if (!url) return;
      const img = document.createElement("img");
      img.alt = "Tu foto de perfil";
      img.src = url;
      avatar.replaceChildren(img);
    }).catch(() => {});
  } else {
    avatar.appendChild(icono("account", "grande"));
  }
  $("btn-quitar-foto").hidden = !estado.usuario.tiene_foto;
  $("perfil-nombre").textContent = estado.usuario.nombre;
  $("perfil-id").textContent = estado.usuario.codigo_publico || "—";
  $("perfil-huella").textContent = estado.miHuella || "—";
  $("perfil-estado").textContent =
    "Estado: " + estado.usuario.estado +
    (estado.usuario.es_admin ? " · Administrador" : "");
}

async function cambiarFotoPerfil(evento) {
  const input = evento.target;
  const archivo = input.files && input.files[0];
  input.value = "";
  if (!archivo) return;
  if (!/^image\//.test(archivo.type)) {
    toast("Elige una imagen para tu foto de perfil.");
    return;
  }
  const etiquetaFoto = document.querySelector('label[for="input-foto-perfil"]');
  const restaurarEtiqueta = ponerCargando(etiquetaFoto, "Abriendo…");
  try {
    await abrirEditorRecorte(archivo);
  } catch (e) {
    toast("No se pudo abrir la imagen: " + e.message);
  } finally {
    restaurarEtiqueta();
  }
}

async function quitarFotoPerfil() {
  const restaurarBoton = ponerCargando($("btn-quitar-foto"), "Quitando…");
  try {
    estado.usuario = await api("/api/foto-perfil", {
      method: "POST",
      body: { foto_base64: null },
    });
    guardarSesion();
    invalidarFotoPerfil(estado.usuario.id);
    pintarPerfil();
    toast("Foto de perfil quitada.");
  } catch (e) {
    toast(e.message);
  } finally {
    restaurarBoton();
  }
}


// ─────────────── Recorte de foto de perfil ───────────────
// Editor con arrastre + zoom sobre canvas; la guía circular muestra cómo
// se verá el avatar. Al confirmar se exporta JPEG cuadrado de 512px.
const recorte = { img: null, escala: 1, base: 1, x: 0, y: 0, arrastrando: null };

async function abrirEditorRecorte(archivo) {
  const url = URL.createObjectURL(archivo);
  try {
    const img = await new Promise((resolver, rechazar) => {
      const i = new Image();
      i.onload = () => resolver(i);
      i.onerror = rechazar;
      i.src = url;
    });
    recorte.img = img;
    const lienzo = $("recorte-lienzo");
    recorte.base = Math.max(lienzo.width / img.naturalWidth,
      lienzo.height / img.naturalHeight);
    recorte.escala = 1;
    recorte.x = (lienzo.width - img.naturalWidth * recorte.base) / 2;
    recorte.y = (lienzo.height - img.naturalHeight * recorte.base) / 2;
    $("recorte-zoom").value = "1";
    $("modal-recorte").hidden = false;
    registrarCapa("recorte", () => { $("modal-recorte").hidden = true; });
    dibujarRecorte();
  } finally {
    // No revocar aún: la imagen cargada puede seguir usándola.
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
}
function dibujarRecorte() {
  const lienzo = $("recorte-lienzo");
  const ctx = lienzo.getContext("2d");
  ctx.fillStyle = "#000";
  ctx.fillRect(0, 0, lienzo.width, lienzo.height);
  if (!recorte.img) return;
  const e = recorte.base * recorte.escala;
  ctx.drawImage(recorte.img, recorte.x, recorte.y,
    recorte.img.naturalWidth * e, recorte.img.naturalHeight * e);
}
function limitarRecorte() {
  const lienzo = $("recorte-lienzo");
  const e = recorte.base * recorte.escala;
  const w = recorte.img.naturalWidth * e;
  const h = recorte.img.naturalHeight * e;
  recorte.x = Math.min(0, Math.max(lienzo.width - w, recorte.x));
  recorte.y = Math.min(0, Math.max(lienzo.height - h, recorte.y));
}
async function confirmarRecorte() {
  if (!recorte.img) return;
  const restaurarBoton = ponerCargando($("btn-usar-recorte"), "Guardando…");
  $("btn-cancelar-recorte").disabled = true;
  const origen = $("recorte-lienzo");
  const destino = document.createElement("canvas");
  destino.width = 512; destino.height = 512;
  destino.getContext("2d").drawImage(origen, 0, 0, 512, 512);
  try {
    const blob = await new Promise((r) => destino.toBlob(r, "image/jpeg", 0.85));
    if (!blob) { toast("No se pudo procesar la imagen."); return; }
    const bytes = new Uint8Array(await blob.arrayBuffer());
    let binario = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binario += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    estado.usuario = await api("/api/foto-perfil", {
      method: "POST",
      body: { foto_base64: btoa(binario) },
    });
    $("modal-recorte").hidden = true;
    quitarCapa("recorte");
    recorte.img = null;
    guardarSesion();
    invalidarFotoPerfil(estado.usuario.id);
    pintarPerfil();
    toast("Foto de perfil actualizada. Solo la ven tus amigos.");
  } catch (e) {
    toast("No se pudo subir la foto: " + e.message);
  } finally {
    restaurarBoton();
    $("btn-cancelar-recorte").disabled = false;
  }
}
function conectarEditorRecorte() {
  const lienzo = $("recorte-lienzo");
  lienzo.addEventListener("pointerdown", (e) => {
    recorte.arrastrando = { x: e.clientX, y: e.clientY, ox: recorte.x, oy: recorte.y };
    lienzo.setPointerCapture(e.pointerId);
  });
  lienzo.addEventListener("pointermove", (e) => {
    if (!recorte.arrastrando) return;
    const rect = lienzo.getBoundingClientRect();
    const factor = lienzo.width / rect.width;
    recorte.x = recorte.arrastrando.ox + (e.clientX - recorte.arrastrando.x) * factor;
    recorte.y = recorte.arrastrando.oy + (e.clientY - recorte.arrastrando.y) * factor;
    limitarRecorte();
    dibujarRecorte();
  });
  const soltar = () => { recorte.arrastrando = null; };
  lienzo.addEventListener("pointerup", soltar);
  lienzo.addEventListener("pointercancel", soltar);
  $("recorte-zoom").addEventListener("input", (e) => {
    const lienzo2 = $("recorte-lienzo");
    const centro = lienzo2.width / 2;
    const anterior = recorte.base * recorte.escala;
    recorte.escala = Number(e.target.value);
    const nueva = recorte.base * recorte.escala;
    recorte.x = centro - (centro - recorte.x) * (nueva / anterior);
    recorte.y = centro - (centro - recorte.y) * (nueva / anterior);
    limitarRecorte();
    dibujarRecorte();
  });
  $("btn-cancelar-recorte").addEventListener("click", () => {
    $("modal-recorte").hidden = true;
    quitarCapa("recorte");
    recorte.img = null;
  });
  $("btn-usar-recorte").addEventListener("click", confirmarRecorte);
}

// ───────────────── Chats (DM) y Grupos, pestañas separadas ─────────────────

async function cargarConversaciones() {
  if (!estado.token) return;
  pintarConversaciones(); // caché local primero (offline se ve igual)
  if (!estado.conversacionesCargadas && !estado.conversaciones.length) {
    // Primera carga sin caché: skeleton en vez de lista vacía.
    pintarSkeleton($("lista-grupos"), 3);
    $("grupos-vacio").hidden = true;
    const listaChats = $("lista-conversaciones");
    for (let i = 0; i < 3; i++) {
      const li = el("li", "skeleton");
      li.setAttribute("aria-hidden", "true");
      li.appendChild(el("span", "skeleton-avatar"));
      const info = el("div", "sala-info");
      info.appendChild(el("span", "skeleton-linea ancha"));
      info.appendChild(el("span", "skeleton-linea corta"));
      li.appendChild(info);
      listaChats.appendChild(li);
    }
    $("chats-vacio").hidden = true;
  }
  try {
    estado.conversaciones = await api("/api/conversaciones") || [];
    guardarCache("conversaciones", estado.conversaciones);
    mostrarError("chats-error", "");
  } catch (e) {
    // Sin red: se queda la caché y el banner lo indica; sin caché, error.
    if (e.status !== 401 && !estado.conversaciones.length) {
      mostrarError("chats-error", e.message);
    }
  }
  estado.conversacionesCargadas = true;
  pintarConversaciones();
}

function pintarConversaciones() {
  const lista = [...estado.conversaciones];
  if (estado.usuario &&
      !lista.some((c) => c.tipo === "dm" && c.id === estado.usuario.id)) {
    lista.push({
      tipo: "dm", id: estado.usuario.id, nombre: estado.usuario.nombre,
      codigo: null, tiene_foto: !!estado.usuario.tiene_foto,
      en_linea: true, ultimo_mensaje_en: null,
    });
  }
  const ordenadas = lista.sort((a, b) =>
    String(b.ultimo_mensaje_en || "").localeCompare(String(a.ultimo_mensaje_en || "")));
  pintarListaConversaciones(
    $("lista-conversaciones"), $("chats-vacio"),
    ordenadas.filter((c) => c.tipo === "dm"));
  pintarListaConversaciones(
    $("lista-grupos"), $("grupos-vacio"),
    ordenadas.filter((c) => c.tipo === "grupo"));
}

function pintarListaConversaciones(lista, vacio, conversaciones) {
  lista.replaceChildren();
  vacio.hidden = conversaciones.length > 0;
  for (const conv of conversaciones) {
    const li = el("li");
    li.appendChild(avatarDe(conv.nombre,
      conv.tipo === "dm" ? conv.id : null, conv.tiene_foto));
    const info = el("div", "sala-info");
    const nombre = el("div", "nombre", conv.nombre || "(sin nombre)");
    if (conv.tipo === "grupo") nombre.appendChild(el("span", "chip", " grupo"));
    info.appendChild(nombre);
    info.appendChild(el("div", "mini",
      conv.tipo === "dm"
        ? (conv.en_linea ? "en línea" : "sin conexión")
        : "Grupo · Código: " + (conv.codigo || "")));
    li.appendChild(info);
    const meta = el("div", "conv-meta");
    if (conv.ultimo_mensaje_en) {
      meta.appendChild(el("span", "conv-hora", formatearHora(conv.ultimo_mensaje_en)));
    }
    if (conv.tipo === "dm") {
      meta.appendChild(el("span", "presencia-punto" + (conv.en_linea ? "" : " apagado")));
    }
    li.appendChild(meta);
    li.addEventListener("click", () => abrirConversacionDeLista(conv));
    lista.appendChild(li);
  }
}

async function abrirConversacionDeLista(conv) {
  if (conv.tipo === "grupo") {
    abrirSala({ id: conv.id, nombre: conv.nombre, codigo: conv.codigo });
    return;
  }
  if (estado.usuario && conv.id === estado.usuario.id) {
    abrirDM({
      id: estado.usuario.id, nombre: estado.usuario.nombre,
      clave_publica: estado.miClavePublica,
      tiene_foto: !!estado.usuario.tiene_foto, en_linea: true,
    });
    return;
  }
  // DM: conv.id es el id del amigo; su clave pública viene de Amigos
  // (ya no viaja su código CF en la lista de conversaciones).
  let amigo = estado.amigosDatos.amigos.find((a) => a.id === conv.id);
  if (!amigo) {
    await cargarAmigos();
    amigo = estado.amigosDatos.amigos.find((a) => a.id === conv.id);
  }
  if (!amigo) {
    amigo = {
      id: conv.id, nombre: conv.nombre, en_linea: conv.en_linea,
      clave_publica: null, tiene_foto: conv.tiene_foto,
    };
  }
  abrirDM(amigo);
}

async function crearGrupo(evento) {
  evento.preventDefault();
  const nombre = $("crear-grupo-nombre").value.trim();
  if (!nombre) return;
  try {
    const sala = await api("/api/salas", { method: "POST", body: { nombre } });
    $("crear-grupo-nombre").value = "";
    $("grupo-creado-codigo").textContent = sala.codigo;
    $("grupo-creado").hidden = false;
    $("btn-copiar-codigo-grupo").onclick = () =>
      copiarTexto(sala.codigo, "Código del grupo");
    toast("Grupo «" + sala.nombre + "» creado. Comparte el código " + sala.codigo);
    await cargarConversaciones();
  } catch (e) {
    mostrarError("grupos-error", e.message);
  }
}

async function unirseGrupo(evento) {
  evento.preventDefault();
  const codigo = $("unirse-grupo-codigo").value.trim();
  if (!codigo) return;
  try {
    const sala = await api("/api/salas/unirse", { method: "POST", body: { codigo } });
    $("unirse-grupo-codigo").value = "";
    await cargarConversaciones();
    if (sala && sala.id) abrirSala(sala);
  } catch (e) {
    mostrarError("grupos-error", e.message);
  }
}

// ───────────────────────── Amigos ─────────────────────────

async function cargarAmigos() {
  if (!estado.token) return;
  const sinDatos = !estado.amigosDatos.amigos.length &&
    !estado.amigosDatos.recibidas.length && !estado.amigosDatos.enviadas.length;
  if (!estado.amigosCargados && sinDatos) {
    pintarSkeleton($("lista-amigos"), 4);
    $("amigos-vacio").hidden = true;
  }
  try {
    const datos = await api("/api/amigos");
    estado.amigosDatos = {
      amigos: datos.amigos || [],
      recibidas: datos.recibidas || [],
      enviadas: datos.enviadas || [],
    };
    guardarCache("amigos", estado.amigosDatos);
    await registrarClavesVistas(estado.amigosDatos.amigos);
    await registrarClavesVistas(estado.amigosDatos.recibidas.map((s) => s.usuario));
  } catch (e) {
    if (e.status !== 401 && !e.esRed) toast(e.message);
  }
  estado.amigosCargados = true;
  pintarAmigos();
  actualizarBotonLlamarDM();
}

function filaPersona(usuario, opciones = {}) {
  const li = el("li");
  if (opciones.enLinea != null) {
    li.appendChild(el("span", "presencia-punto" + (opciones.enLinea ? "" : " apagado")));
  }
  li.appendChild(avatarDe(usuario.nombre,
    opciones.foto ? usuario.id : null, opciones.foto && usuario.tiene_foto));
  const info = el("div", "sala-info");
  const nombre = el("div", "nombre", usuario.nombre || "(sin nombre)");
  if (usuario.es_admin) nombre.appendChild(el("span", "chip admin", " admin"));
  if (opciones.chipEstado) {
    nombre.appendChild(el("span", "chip " + usuario.estado, " " + usuario.estado));
  }
  info.appendChild(nombre);
  // El código CF solo se muestra donde ya se conoce legítimamente:
  // resultado de buscar por ese código y panel del admin. En amigos,
  // solicitudes y grupos no se expone el ID de nadie.
  const partesMini = [];
  if (opciones.mostrarCodigo && usuario.codigo_publico) {
    partesMini.push(usuario.codigo_publico);
  }
  if (opciones.enLinea != null) {
    partesMini.push(opciones.enLinea ? "en línea" : "sin conexión");
  }
  if (opciones.extra) partesMini.push(opciones.extra);
  if (partesMini.length) {
    info.appendChild(el("div", "mini", partesMini.join(" · ")));
  }
  // Huella: solo se avisa si la clave CAMBIÓ (lo único necesario).
  if (opciones.huella) {
    const registro = estado.registroClaves[usuario.id];
    if (registro && registro.cambioSinVerificar) {
      info.appendChild(el("div", "aviso-clave",
        "⚠ Su clave cambió. Verifica su huella en su perfil."));
    }
  }
  li.appendChild(info);
  if (opciones.acciones && opciones.acciones.length) {
    const acciones = el("div", "persona-acciones");
    for (const accion of opciones.acciones) acciones.appendChild(accion);
    li.appendChild(acciones);
  }
  return li;
}

function pintarAmigos() {
  const { amigos, recibidas, enviadas } = estado.amigosDatos;
  const insignia = $("amigos-insignia");
  insignia.textContent = String(recibidas.length);
  insignia.hidden = recibidas.length === 0;

  $("bloque-recibidas").hidden = recibidas.length === 0;
  const listaRecibidas = $("lista-recibidas");
  listaRecibidas.replaceChildren();
  for (const solicitud of recibidas) {
    listaRecibidas.appendChild(filaPersona(solicitud.usuario, {
      acciones: [
        boton("Aceptar", "primario pequeno", () =>
          responderSolicitud(solicitud.solicitud_id, "aceptar", solicitud.usuario)),
        boton("Rechazar", "pequeno", () =>
          responderSolicitud(solicitud.solicitud_id, "rechazar", solicitud.usuario)),
      ],
    }));
  }

  $("bloque-enviadas").hidden = enviadas.length === 0;
  const listaEnviadas = $("lista-enviadas");
  listaEnviadas.replaceChildren();
  for (const solicitud of enviadas) {
    listaEnviadas.appendChild(filaPersona(solicitud.usuario, {
      extra: "esperando respuesta",
    }));
  }

  const listaAmigos = $("lista-amigos");
  listaAmigos.replaceChildren();
  $("amigos-vacio").hidden = amigos.length > 0;
  for (const amigo of amigos) {
    const registro = estado.registroClaves[amigo.id];
    const acciones = [
      botonIcono("chat", "Chat", "primario pequeno", () => abrirDM(amigo)),
    ];
    const btnLlamar = botonIcono("call", "Llamar", "pequeno", () => iniciarLlamada(amigo, null));
    btnLlamar.disabled = !amigo.en_linea || llamada.estado !== "libre";
    acciones.push(btnLlamar);
    acciones.push(boton("Eliminar", "fantasma pequeno", () => eliminarAmigo(amigo)));
    listaAmigos.appendChild(filaPersona(amigo, {
      enLinea: !!amigo.en_linea,
      huella: true,
      foto: true,
      acciones,
    }));
  }
}

async function buscarAmigo(evento) {
  evento.preventDefault();
  const codigo = $("buscar-codigo").value.trim().toUpperCase();
  if (!codigo) return;
  mostrarError("buscar-error", "");
  $("buscar-resultado").hidden = true;
  if (estado.usuario && codigo === estado.usuario.codigo_publico) {
    mostrarError("buscar-error", "Ese es tu propio ID. Compártelo para que te agreguen.");
    return;
  }
  try {
    const datos = await api("/api/usuarios/buscar?codigo=" + encodeURIComponent(codigo));
    estado.ultimoBuscado = datos;
    await registrarClaveVista(datos.usuario);
    pintarResultadoBusqueda();
  } catch (e) {
    mostrarError("buscar-error", e.message);
  }
}

function pintarResultadoBusqueda() {
  const contenedor = $("buscar-resultado");
  contenedor.replaceChildren();
  if (!estado.ultimoBuscado) {
    contenedor.hidden = true;
    return;
  }
  const { usuario, relacion } = estado.ultimoBuscado;
  const acciones = [];
  if (relacion === "ninguna") {
    acciones.push(boton("Solicitar amistad", "primario pequeno", async () => {
      try {
        await api("/api/amigos/solicitar", {
          method: "POST",
          body: { codigo_publico: usuario.codigo_publico },
        });
        toast("Solicitud enviada a " + usuario.nombre + ".");
        estado.ultimoBuscado.relacion = "enviada";
        pintarResultadoBusqueda();
        cargarAmigos();
      } catch (e) {
        toast(e.message);
      }
    }));
  } else if (relacion === "enviada") {
    const b = boton("Solicitud enviada", "pequeno", () => {});
    b.disabled = true;
    acciones.push(b);
  } else if (relacion === "recibida") {
    acciones.push(boton("Aceptar su solicitud", "primario pequeno", async () => {
      await cargarAmigos();
      const solicitud = estado.amigosDatos.recibidas
        .find((s) => s.usuario.id === usuario.id);
      if (!solicitud) {
        toast("La solicitud ya no está. Actualiza la lista.");
        return;
      }
      await responderSolicitud(solicitud.solicitud_id, "aceptar", usuario);
      estado.ultimoBuscado.relacion = "amigos";
      pintarResultadoBusqueda();
    }));
  } else if (relacion === "amigos") {
    const b = botonIcono("check", "Ya son amigos", "pequeno", () => {});
    b.disabled = true;
    acciones.push(b);
    acciones.push(botonIcono("chat", "Chat", "primario pequeno", () => {
      const amigo = estado.amigosDatos.amigos.find((a) => a.id === usuario.id) || usuario;
      abrirDM(amigo);
    }));
  }
  const lista = el("ul", "lista-personas");
  lista.appendChild(filaPersona(usuario, { huella: true, mostrarCodigo: true, acciones }));
  contenedor.appendChild(lista);
  contenedor.hidden = false;
}

async function responderSolicitud(solicitudId, accion, usuario) {
  try {
    await api("/api/amigos/" + solicitudId + "/" + accion, { method: "POST" });
    toast(accion === "aceptar"
      ? "Ahora " + usuario.nombre + " y tú son amigos."
      : "Solicitud de " + usuario.nombre + " rechazada.");
    await cargarAmigos();
    cargarConversaciones();
  } catch (e) {
    toast(e.message);
  }
}

async function eliminarAmigo(amigo) {
  if (!confirm("¿Eliminar a " + amigo.nombre + " de tus amigos? " +
      "Ya no podrán escribirse ni llamarse.")) return;
  try {
    await api("/api/amigos/" + amigo.id, { method: "DELETE" });
    toast(amigo.nombre + " eliminado de tus amigos.");
    await cargarAmigos();
    cargarConversaciones();
  } catch (e) {
    toast(e.message);
  }
}

// ───────────────────────── Admin ─────────────────────────

async function cargarAdmin() {
  if (!estado.usuario || !estado.usuario.es_admin) return;
  if (!estado.adminCargado && !estado.usuariosAdmin.length) {
    pintarSkeleton($("lista-pendientes"), 2);
    pintarSkeleton($("lista-usuarios"), 4);
    $("pendientes-vacio").hidden = true;
  }
  try {
    estado.usuariosAdmin = await api("/api/admin/usuarios") || [];
    mostrarError("admin-error", "");
  } catch (e) {
    if (e.status !== 401) mostrarError("admin-error", e.message);
  }
  estado.adminCargado = true;
  pintarAdmin();
}

function accionesAdmin(usuario) {
  if (estado.usuario && usuario.id === estado.usuario.id) return [];
  const acciones = [];
  const textosCargando = {
    aprobar: "Aprobando…", rechazar: "Rechazando…",
    desactivar: "Desactivando…", activar: "Activando…",
  };
  const hacer = (accion, texto, clase) => {
    const b = boton(texto, clase + " pequeno", async () => {
      const restaurarBoton = ponerCargando(b, textosCargando[accion] || "Guardando…");
      try {
        await api("/api/admin/usuarios/" + usuario.id + "/" + accion, { method: "POST" });
        toast(usuario.nombre + ": " + texto.toLowerCase() + " ✓");
        await cargarAdmin();
      } catch (e) {
        toast(e.message);
      } finally {
        restaurarBoton();
      }
    });
    return b;
  };
  if (usuario.estado === "pendiente") {
    acciones.push(hacer("aprobar", "Aprobar", "exito"));
    acciones.push(hacer("rechazar", "Rechazar", "peligro"));
  } else if (usuario.estado === "aprobado") {
    acciones.push(hacer("desactivar", "Desactivar", "peligro"));
  } else if (usuario.estado === "desactivado") {
    acciones.push(hacer("activar", "Activar", "exito"));
  } else if (usuario.estado === "rechazado") {
    acciones.push(hacer("aprobar", "Aprobar", "exito"));
  }
  return acciones;
}

function pintarAdmin() {
  const pendientes = estado.usuariosAdmin.filter((u) => u.estado === "pendiente");
  const listaPendientes = $("lista-pendientes");
  listaPendientes.replaceChildren();
  $("pendientes-vacio").hidden = pendientes.length > 0;
  for (const usuario of pendientes) {
    listaPendientes.appendChild(filaPersona(usuario, {
      chipEstado: true,
      mostrarCodigo: true,
      acciones: accionesAdmin(usuario),
    }));
  }
  const listaUsuarios = $("lista-usuarios");
  listaUsuarios.replaceChildren();
  for (const usuario of estado.usuariosAdmin) {
    listaUsuarios.appendChild(filaPersona(usuario, {
      chipEstado: true,
      mostrarCodigo: true,
      extra: estado.usuario && usuario.id === estado.usuario.id ? "tú" : null,
      acciones: accionesAdmin(usuario),
    }));
  }
}

async function generarInvitacion() {
  const restaurarBoton = ponerCargando(
    $("btn-generar-invitacion"), "Generando…");
  try {
    const datos = await api("/api/admin/invitaciones", { method: "POST" });
    $("invitacion-codigo").textContent = datos.codigo;
    $("invitacion-creada").hidden = false;
    $("btn-copiar-invitacion").onclick = () =>
      copiarTexto(datos.codigo, "Código de invitación");
    $("btn-compartir-invitacion").onclick = () =>
      compartirInvitacion(datos.codigo);
    toast("Código de invitación generado.");
  } catch (e) {
    mostrarError("admin-error", e.message);
  } finally {
    restaurarBoton();
  }
}

/**
 * Comparte solo el código de invitación (el APK lo comparte Diego
 * por WhatsApp u otro medio; el servidor ya viene en la app).
 * Usa la hoja de compartir del sistema si
 * existe (navigator.share) y si no copia el texto al portapapeles.
 */
async function compartirInvitacion(codigo) {
  const texto =
    "¡Te invito a Chatfriends!\n" +
    "Código de invitación: " + codigo + "\n" +
    "Al crear tu cuenta pega el código de invitación y entras directo.";
  if (navigator.share) {
    try {
      await navigator.share({ title: "Invitación a Chatfriend", text: texto });
      return;
    } catch (e) {
      if (e && e.name === "AbortError") return; // canceló: no insistir
      // Sin hoja de compartir usable: cae al portapapeles.
    }
  }
  try {
    await navigator.clipboard.writeText(texto);
    toast("Invitación copiada: pégala donde quieras compartirla.");
  } catch {
    toast(texto);
  }
}

// ───────────────────────── WebSocket ─────────────────────────

function conectarWS() {
  if (!estado.token) return;
  if (estado.ws && estado.ws.readyState <= WebSocket.OPEN) return;
  estado.wsCierreManual = false;
  const baseWs = estado.servidor.replace(/^http/i, "ws"); // http→ws, https→wss
  const ws = new WebSocket(baseWs + "/ws?token=" + encodeURIComponent(estado.token));
  estado.ws = ws;

  ws.onopen = () => {
    estado.wsReintentoMs = 1000;
    fijarEnLinea(true); // también vacía la cola de envío
    const conv = estado.conversacion;
    if (conv && conv.modo === "sala") {
      enviarWS({ tipo: "entrar_sala", sala_id: conv.sala.id });
    }
  };
  ws.onmessage = (ev) => {
    let datos;
    try { datos = JSON.parse(ev.data); } catch { return; }
    manejarEventoWS(datos);
  };
  ws.onclose = () => {
    fijarEnLinea(false);
    if (estado.ws === ws) estado.ws = null;
    if (estado.wsCierreManual || !estado.token) return;
    // Reconexión automática con backoff exponencial (1s → 30s máx).
    const espera = estado.wsReintentoMs;
    estado.wsReintentoMs = Math.min(espera * 2, 30000);
    setTimeout(conectarWS, espera);
  };
  ws.onerror = () => ws.close(); // onclose se encarga de reintentar
}

function desconectarWS() {
  estado.wsCierreManual = true;
  if (estado.ws) estado.ws.close();
  estado.ws = null;
  fijarEnLinea(false);
}

function enviarWS(objeto) {
  if (estado.ws && estado.ws.readyState === WebSocket.OPEN) {
    estado.ws.send(JSON.stringify(objeto));
    return true;
  }
  return false;
}

let temporizadorRefrescoAmigos = null;
function refrescarAmigosYChats() {
  clearTimeout(temporizadorRefrescoAmigos);
  temporizadorRefrescoAmigos = setTimeout(() => {
    cargarAmigos();
    cargarConversaciones();
  }, 300);
}

/** ¿Este mensaje pertenece a la conversación abierta? */
function mensajeEsDeConversacionAbierta(mensaje) {
  const conv = estado.conversacion;
  if (!conv || !mensaje) return false;
  if (conv.modo === "sala") return mensaje.sala_id === conv.sala.id;
  // DM: dm_con identifica al otro; autor_id cubre el caso simétrico.
  // sala_id debe ser null: un mensaje de grupo de ese mismo amigo no es DM.
  return mensaje.sala_id == null &&
    (mensaje.dm_con === conv.amigo.id || mensaje.autor_id === conv.amigo.id);
}

function manejarEventoWS(datos) {
  switch (datos.tipo) {
    case "mensaje": {
      const mensaje = datos.mensaje;
      if (!mensaje) break;
      const abierta = mensajeEsDeConversacionAbierta(mensaje);
      if (abierta) {
        pintarMensaje(mensaje, true);
        if (!document.hidden) marcarLeidosConversacion();
      } else {
        cargarConversaciones();
      }
      // Aviso del sistema si no estás mirando esa conversación (o la
      // app está en segundo plano pero viva). Sin FCM: con la app
      // cerrada no llega nada.
      if (estado.usuario && mensaje.autor_id !== estado.usuario.id &&
          (!abierta || document.hidden)) {
        avisarMensajeNuevo(mensaje);
      }
      break;
    }
    case "estado_mensaje": {
      actualizarEstadoMensaje(datos);
      break;
    }
    case "mensaje_expirado": {
      const nodo = document.querySelector(
        '[data-mensaje-id="' + datos.mensaje_id + '"]');
      if (nodo) nodo.remove();
      estado.mensajesVistos.delete(datos.mensaje_id);
      break;
    }
    case "presencia": {
      const conv = estado.conversacion;
      if (conv && conv.modo === "sala" && datos.sala_id === conv.sala.id) {
        estado.presencia = datos.usuarios || [];
        pintarPresencia();
      }
      break;
    }
    case "senal":
      manejarSenal(datos);
      break;
    case "evento": {
      const evento = datos.evento;
      const conv = estado.conversacion;
      if (evento && conv &&
          ((conv.modo === "sala" && evento.sala_id === conv.sala.id) ||
           (conv.modo === "dm" && evento.dm_con === conv.amigo.id))) {
        cargarEventos();
      }
      break;
    }
    case "recordatorio":
      avisarRecordatorio(datos.evento);
      break;
    case "amistad":
    case "presencia_amigos":
      refrescarAmigosYChats();
      break;
    case "error":
      if (datos.error) toast(datos.error);
      break;
  }
}

// ───────────────── Conversación (grupo o DM) ─────────────────

async function avisarMensajeNuevo(mensaje) {
  let cuerpo = "Mensaje nuevo";
  try {
    const plano = await descifrarMensaje(mensaje);
    if (plano) {
      cuerpo = plano.tipo === "sticker" ? "Sticker " + (plano.emoji || "")
        : plano.esSticker ? "Sticker"
        : plano.texto ? String(plano.texto).slice(0, 120)
        : plano.tipo === "ubicacion" ? "Ubicación"
        : plano.esNotaVoz ? "Nota de voz"
        : (plano.mime || "").startsWith("image/") ? "Foto"
        : (plano.mime || "").startsWith("video/") ? "Video"
        : "Archivo";
    }
  } catch { /* sin descifrar: aviso genérico */ }
  const llego = await notificarSistema(mensaje.autor_nombre || "Chatfriends", cuerpo);
  if (!llego && !document.hidden) toast("Mensaje nuevo");
}

function contextoMensajes(convOpt) {
  const conv = convOpt || estado.conversacion;
  if (conv.modo === "sala") return "sala:" + conv.sala.id;
  const a = estado.usuario.id;
  const b = conv.amigo.id;
  return "dm:" + Math.min(a, b) + ":" + Math.max(a, b);
}

function contextoEventos() {
  const conv = estado.conversacion;
  if (conv.modo === "sala") return "evento:sala:" + conv.sala.id;
  const a = estado.usuario.id;
  const b = conv.amigo.id;
  return "evento:dm:" + Math.min(a, b) + ":" + Math.max(a, b);
}

function rutaConversacion(recurso, convOpt) {
  const conv = convOpt || estado.conversacion;
  return conv.modo === "sala"
    ? "/api/salas/" + conv.sala.id + "/" + recurso
    : "/api/dm/" + conv.amigo.id + "/" + recurso;
}

function prepararVistaConversacion() {
  estado.mensajesVistos = new Set();
  estado.eventos = [];
  estado.presencia = [];
  limpiarPreviews();
  cargarEfimero();
  $("banner-evento").hidden = true;
  estado.eventoCercano = null;
  const cargando = el("div", "cargando-mensajes");
  cargando.appendChild(el("span", "spinner"));
  cargando.appendChild(el("span", null, "Cargando mensajes…"));
  $("mensajes").replaceChildren(cargando);
  $("lista-eventos").replaceChildren();
  mostrarVista("sala");
  cambiarPanel("chat");
  pintarPresencia();
}

async function abrirSala(sala) {
  estado.conversacion = { modo: "sala", sala, miembros: [] };
  $("sala-avatar").replaceChildren(avatarDe(sala.nombre));
  $("sala-nombre").textContent = sala.nombre;
  $("sala-meta").textContent = "Grupo · Código: " + sala.codigo;
  $("pestanas-sala").hidden = false;
  $("pestana-llamadas").hidden = false;
  $("btn-copiar-codigo-sala").hidden = false;
  $("btn-llamar-dm").hidden = true;
  prepararVistaConversacion();
  cargarPermisoDescarga();
  enviarWS({ tipo: "entrar_sala", sala_id: sala.id });
  // Miembros primero: sus claves públicas hacen falta para descifrar.
  await cargarMiembros();
  await Promise.all([cargarMensajes(), cargarEventos()]);
  $("input-texto").focus();
}

async function abrirDM(amigo) {
  estado.conversacion = { modo: "dm", amigo };
  $("sala-avatar").replaceChildren(
    avatarDe(amigo.nombre, amigo.id, amigo.tiene_foto));
  $("sala-nombre").textContent = amigo.nombre;
  pintarMetaDM();
  $("pestanas-sala").hidden = false; // Chat + Agenda también en DM
  $("pestana-llamadas").hidden = true; // presencia/llamar: botón en cabecera
  $("btn-copiar-codigo-sala").hidden = true;
  $("btn-llamar-dm").hidden =
    !!estado.usuario && amigo.id === estado.usuario.id;
  actualizarBotonLlamarDM();
  prepararVistaConversacion();
  cargarPermisoDescarga();
  await registrarClaveVista(amigo);
  await Promise.all([cargarMensajes(), cargarEventos()]);
  $("input-texto").focus();
}

function pintarMetaDM() {
  const conv = estado.conversacion;
  if (!conv || conv.modo !== "dm") return;
  $("sala-meta").textContent =
    estado.usuario && conv.amigo.id === estado.usuario.id
      ? ""
      : conv.amigo.en_linea ? "en línea" : "sin conexión";
}

function actualizarBotonLlamarDM() {
  const conv = estado.conversacion;
  const btn = $("btn-llamar-dm");
  if (!conv || conv.modo !== "dm") return;
  // En línea según la lista de amigos más reciente, si la tenemos.
  const fresco = estado.amigosDatos.amigos.find((a) => a.id === conv.amigo.id);
  if (fresco) conv.amigo.en_linea = fresco.en_linea;
  if (estado.usuario && conv.amigo.id === estado.usuario.id) {
    btn.disabled = true;
    pintarMetaDM();
    return;
  }
  btn.disabled = !conv.amigo.en_linea || llamada.estado !== "libre";
  btn.title = conv.amigo.en_linea ? "Llamar" : "Sin conexión";
  pintarMetaDM();
}

function volverAChats() {
  const eraGrupo = estado.conversacion && estado.conversacion.modo === "sala";
  estado.conversacion = null;
  cerrarVisor();
  limpiarPreviews();
  terminarGrabacion(true);
  mostrarVista("principal");
  // De un grupo se vuelve a Grupos; de un DM, a Chats.
  cambiarSeccion(eraGrupo ? "grupos" : "chats");
}

function cambiarPanel(panel) {
  for (const p of ["chat", "agenda", "info", "llamadas"]) $("panel-" + p).hidden = p !== panel;
  document.querySelectorAll(".pestana").forEach((b) =>
    b.classList.toggle("activa", b.dataset.panel === panel));
  if (panel === "chat") bajarChat(false);
  if (panel === "info") pintarInfoChat();
}

async function cargarMiembros() {
  const conv = estado.conversacion;
  if (!conv || conv.modo !== "sala") return [];
  try {
    conv.miembros = await api("/api/salas/" + conv.sala.id + "/miembros") || [];
    await registrarClavesVistas(conv.miembros);
    $("sala-meta").textContent =
      "Grupo · Código: " + conv.sala.codigo + " · " + conv.miembros.length + " miembros";
  } catch (e) {
    toast(e.message);
  }
  return conv.miembros;
}

/**
 * Destinatarios de un envío en la conversación abierta, con clave pública
 * fresca: miembros del grupo, o [yo, amigo] en DM. Lanza con mensaje claro
 * si a alguien le falta clave (no se envía nada a medias).
 */
async function obtenerDestinatarios(convOpt) {
  const conv = convOpt || estado.conversacion;
  let destinatarios;
  if (conv.modo === "sala") {
    destinatarios = mismaConversacion(conv, estado.conversacion)
      ? await cargarMiembros()
      : await api("/api/salas/" + conv.sala.id + "/miembros") || [];
    if (!destinatarios.length) {
      throw new Error("No se pudieron cargar los miembros del grupo.");
    }
    await registrarClavesVistas(destinatarios);
  } else if (conv.amigo.id === estado.usuario.id) {
    destinatarios = [
      { id: estado.usuario.id, nombre: estado.usuario.nombre, clave_publica: estado.miClavePublica },
    ];
  } else {
    // Clave fresca del amigo desde Amigos (pudo cambiar de dispositivo).
    // Sin red se usa la cacheada; con red, si ya no es amigo no se envía.
    await cargarAmigos();
    const fresco = estado.amigosDatos.amigos.find((a) => a.id === conv.amigo.id);
    if (fresco) {
      conv.amigo = { ...conv.amigo, ...fresco };
    } else if (estado.enLinea) {
      throw new Error("Ya no son amigos: no se puede enviar el mensaje.");
    }
    await registrarClaveVista(conv.amigo);
    if (mismaConversacion(conv, estado.conversacion)) pintarMetaDM();
    destinatarios = [
      { id: estado.usuario.id, nombre: estado.usuario.nombre, clave_publica: estado.miClavePublica },
      conv.amigo,
    ];
  }
  const sinClave = destinatarios.filter((d) =>
    d.id === estado.usuario.id ? !estado.miClavePublica : !d.clave_publica);
  if (sinClave.length) {
    throw new Error("No se puede enviar cifrado: " +
      sinClave.map((d) => d.nombre || ("usuario " + d.id)).join(", ") +
      " todavía no tiene clave de cifrado. Pídele que entre a la app y reintenta.");
  }
  // Mi copia siempre con mi clave actual, venga lo que venga del servidor.
  return destinatarios.map((d) => d.id === estado.usuario.id
    ? { ...d, clave_publica: estado.miClavePublica }
    : d);
}

// ───────────────────────── Chat cifrado ─────────────────────────

async function cargarMensajes() {
  if (!estado.conversacion) return;
  const conv = estado.conversacion;
  // Últimos mensajes descifrados en caché: se ven sin internet.
  const cache = leerCache("mensajes", claveConvCache(conv)) || [];
  for (const m of cache) pintarMensaje(m, false);
  await estado.colaPintado;
  if (estado.conversacion !== conv) return;
  if (cache.length) quitarCargandoMensajes();
  bajarChat(false);
  pintarPendientesDeConversacion();
  try {
    const mensajes = await api(rutaConversacion("mensajes")) || [];
    if (estado.conversacion !== conv) return;
    if (cache.length) {
      // Repintar desde el servidor para no duplicar ni desordenar.
      estado.mensajesVistos = new Set();
      $("mensajes").replaceChildren();
    }
    for (const m of mensajes) pintarMensaje(m, false);
    await estado.colaPintado;
    if (estado.conversacion !== conv) return;
    bajarChat(false);
    pintarPendientesDeConversacion();
    marcarLeidosConversacion();
  } catch (e) {
    if (e.status !== 401 && !e.esRed) toast(e.message);
    // Sin red: quedan la caché y los pendientes; el banner lo indica.
  } finally {
    if (estado.conversacion === conv) quitarCargandoMensajes();
  }
}

function quitarCargandoMensajes() {
  const nodo = document.querySelector("#mensajes .cargando-mensajes");
  if (nodo) nodo.remove();
}

/**
 * Descifra mi copia de un mensaje. Prueba las claves conocidas del autor
 * (actual y anteriores). Devuelve el objeto plaintext o null si no se pudo
 * (clave distinta, autor desconocido, copia manipulada…).
 */
async function descifrarMensaje(mensaje) {
  if (mensaje.plano_cache) return mensaje.plano_cache; // caché offline
  if (!mensaje.iv || !mensaje.ciphertext) return null;
  let contexto;
  if (mensaje.sala_id != null) {
    contexto = "sala:" + mensaje.sala_id;
  } else {
    const otro = mensaje.autor_id === estado.usuario.id
      ? mensaje.dm_con
      : mensaje.autor_id;
    contexto = "dm:" + Math.min(estado.usuario.id, otro) +
      ":" + Math.max(estado.usuario.id, otro);
  }
  const candidatas = mensaje.autor_id === estado.usuario.id
    ? [estado.miClavePublica]
    : clavesConocidasDe(mensaje.autor_id);
  // Clave actual del miembro/amigo abierto, por si aún no estaba registrada.
  const conv = estado.conversacion;
  if (conv && mensaje.autor_id !== estado.usuario.id) {
    const conocido = conv.modo === "sala"
      ? conv.miembros.find((m) => m.id === mensaje.autor_id)
      : (conv.amigo.id === mensaje.autor_id ? conv.amigo : null);
    if (conocido && conocido.clave_publica &&
        !candidatas.includes(conocido.clave_publica)) {
      candidatas.unshift(conocido.clave_publica);
    }
  }
  for (const claveAutor of candidatas) {
    if (!claveAutor) continue;
    try {
      const plano = await Cripto.descifrarCopia(
        { iv: mensaje.iv, ciphertext: mensaje.ciphertext },
        claveAutor, contexto, mensaje.autor_id, estado.usuario.id);
      return JSON.parse(plano);
    } catch { /* probar la siguiente clave conocida */ }
  }
  return null;
}

/** Pinta en orden de llegada (cola), con dedupe por id REST vs WS. */
function pintarMensaje(mensaje, enVivo) {
  const convAlPintar = estado.conversacion;
  estado.colaPintado = estado.colaPintado.then(async () => {
    if (!mensaje || mensaje.id == null) return;
    if (estado.conversacion !== convAlPintar) return; // cambió de conversación
    if (estado.mensajesVistos.has(mensaje.id)) return;
    estado.mensajesVistos.add(mensaje.id);

    const contenedor = $("mensajes");
    const cercaDelFondo =
      contenedor.scrollHeight - contenedor.scrollTop - contenedor.clientHeight < 160;
    const propio = estado.usuario && mensaje.autor_id === estado.usuario.id;

    const burbuja = el("div", "mensaje" + (propio ? " propio" : ""));
    burbuja.dataset.mensajeId = mensaje.id;
    if (!propio) {
      const autor = el("div", "autor");
      const conv = estado.conversacion;
      const miembro = conv && conv.modo === "sala"
        ? conv.miembros.find((m) => m.id === mensaje.autor_id)
        : null;
      autor.appendChild(avatarDe(
        mensaje.autor_nombre, mensaje.autor_id, miembro && miembro.tiene_foto));
      autor.appendChild(el("span", null, mensaje.autor_nombre || "Alguien"));
      if (miembro) {
        autor.classList.add("autor-clicable");
        autor.setAttribute("role", "button");
        autor.title = "Ver perfil";
        autor.addEventListener("click", () => abrirPerfilContacto(miembro));
      }
      burbuja.appendChild(autor);
    }

    const plano = await descifrarMensaje(mensaje);
    if (estado.conversacion !== convAlPintar) return;
    if (plano && !mensaje.plano_cache) {
      const clave = claveConvCache(convAlPintar);
      const previos = (leerCache("mensajes", clave) || [])
        .filter((m) => m.id !== mensaje.id);
      previos.push({
        id: mensaje.id, autor_id: mensaje.autor_id,
        autor_nombre: mensaje.autor_nombre, sala_id: mensaje.sala_id,
        dm_con: mensaje.dm_con, tipo: mensaje.tipo,
        archivo_id: mensaje.archivo_id, creado_en: mensaje.creado_en,
        expira_en: mensaje.expira_en, plano_cache: plano,
        estado: mensaje.estado || null,
        entregados: mensaje.entregados || 0,
        leidos: mensaje.leidos || 0,
        destinatarios: mensaje.destinatarios || 0,
      });
      guardarCache("mensajes", previos.slice(-100), clave);
    }
    const expira = mensaje.expira_en || (plano && plano.expira_en);
    if (expira && new Date(expira) <= new Date()) return; // ya venció
    if (!plano) {
      burbuja.appendChild(el("div", "texto no-descifrado",
        "No se pudo abrir este mensaje"));
    } else if (plano.tipo === "sticker") {
      burbuja.classList.add("burbuja-sticker");
      burbuja.appendChild(el("div", "sticker-emoji", plano.emoji || "🙂"));
    } else if (plano.tipo === "ubicacion") {
      burbuja.appendChild(tarjetaUbicacion(plano));
    } else if (mensaje.tipo === "archivo" || plano.tipo === "archivo") {
      if (plano.esSticker) burbuja.classList.add("burbuja-sticker");
      burbuja.appendChild(tarjetaArchivo(mensaje, plano));
      if (plano.texto) burbuja.appendChild(el("div", "texto caption-archivo", plano.texto));
    } else {
      burbuja.appendChild(el("div", "texto", plano.texto || ""));
    }
    const pie = el("div", "hora");
    if (expira) {
      const marca = el("span", "marca-efimero");
      marca.appendChild(icono("timer", "chico"));
      marca.appendChild(el("span", null, textoRestante(expira) + " · "));
      pie.appendChild(marca);
      const ms = new Date(expira) - Date.now();
      if (ms < 2147483647) setTimeout(() => burbuja.remove(), Math.max(ms, 0));
    }
    pie.appendChild(el("span", null, formatearHora(mensaje.creado_en)));
    if (propio) pie.appendChild(marcaEstadoMensaje(mensaje));
    burbuja.appendChild(pie);
    contenedor.appendChild(burbuja);

    if (!enVivo || propio || cercaDelFondo) bajarChat(enVivo);
  }).catch(() => {});
  return estado.colaPintado;
}

function bajarChat(suave) {
  const contenedor = $("mensajes");
  contenedor.scrollTo({ top: contenedor.scrollHeight, behavior: suave ? "smooth" : "auto" });
}


// ─────────────── Estados del mensaje ───────────────
// Reloj en la cola offline; ✓ enviado al servidor; ✓✓ entregado;
// ✓✓ de color leído. En grupo, ✓✓ exige a todos y se muestra el
// avance de lectura (2/3) mientras falte alguien.
function textoMarcaEstado(m) {
  const estado = m.estado || "enviado";
  if (estado === "enviado") return "✓";
  if ((m.destinatarios || 0) > 1 && estado !== "leido") {
    return "✓✓ " + (m.leidos || 0) + "/" + m.destinatarios;
  }
  return "✓✓";
}
function marcaEstadoMensaje(mensaje) {
  const marca = el("span", "estado-mensaje estado-" + (mensaje.estado || "enviado"),
    textoMarcaEstado(mensaje));
  marca.title = mensaje.estado === "leido" ? "Leído"
    : mensaje.estado === "entregado" ? "Entregado" : "Enviado";
  return marca;
}
function actualizarEstadoMensaje(datos) {
  const nodo = document.querySelector(
    '[data-mensaje-id="' + datos.mensaje_id + '"] .estado-mensaje');
  if (!nodo) return;
  nodo.className = "estado-mensaje estado-" + datos.estado;
  nodo.textContent = textoMarcaEstado(datos);
  nodo.title = datos.estado === "leido" ? "Leído"
    : datos.estado === "entregado" ? "Entregado" : "Enviado";
}
let temporizadorLeidos = null;
function marcarLeidosConversacion() {
  if (!estado.conversacion || !estado.enLinea) return;
  clearTimeout(temporizadorLeidos);
  temporizadorLeidos = setTimeout(() => {
    if (!estado.conversacion) return;
    api(rutaConversacion("leidos"), { method: "POST", body: {} })
      .catch(() => { /* sin red: se marca en la próxima apertura */ });
  }, 400);
}

// ─────────────── Stickers ───────────────
// Integrados: emojis grandes sin imágenes externas; viajan cifrados
// como plaintext {tipo:"sticker", emoji} (con efímeros y cola offline).
// Propios: foto recortada en cuadrado, guardada SOLO en este
// dispositivo (colección local); al enviar viaja como archivo cifrado
// con esSticker en el plaintext, igual que una foto. Los de imagen no
// se encolan offline (como el resto de archivos).
const STICKERS_EMOJI = ["😀","😂","🥰","😍","😎","🤔","😴","😭",
  "😡","🥳","😱","🤯","👍","👎","👏","🙏",
  "❤️","🔥","🎉","⭐","🌙","☀️","🍕","☕",
  "🐶","🐱","🦊","🐼","🎮","⚽","🚀","💩"];
function stickersPropios() {
  return leerCache("stickers") || [];
}
function guardarStickersPropios(lista) {
  guardarCache("stickers", lista.slice(0, 24));
}
function pintarPanelStickers() {
  const rejilla = $("rejilla-stickers");
  rejilla.replaceChildren();
  for (const s of stickersPropios()) {
    const caja = el("div", "sticker-propio");
    const img = document.createElement("img");
    img.src = s.dataUrl;
    img.alt = "Mi sticker";
    img.draggable = false;
    img.addEventListener("click", () => enviarStickerPropio(s));
    const quitar = el("button", "sticker-quitar", "×");
    quitar.type = "button";
    quitar.title = "Quitar de mi colección";
    quitar.addEventListener("click", (e) => {
      e.stopPropagation();
      guardarStickersPropios(stickersPropios().filter((x) => x.id !== s.id));
      pintarPanelStickers();
    });
    caja.appendChild(img);
    caja.appendChild(quitar);
    rejilla.appendChild(caja);
  }
  for (const emoji of STICKERS_EMOJI) {
    const b = el("button", "sticker-opcion", emoji);
    b.type = "button";
    b.setAttribute("aria-label", "Enviar sticker " + emoji);
    b.addEventListener("click", () => enviarStickerEmoji(emoji));
    rejilla.appendChild(b);
  }
}
async function enviarStickerEmoji(emoji) {
  $("panel-stickers").hidden = true;
  if (!estado.conversacion) return;
  const plano = { tipo: "sticker", emoji };
  if (!estado.enLinea || navigator.onLine === false) {
    encolarPlano(plano);
    return;
  }
  try {
    await enviarPlanoCifrado(plano);
  } catch (e) {
    if (e.esRed) encolarPlano(plano);
    else toast(e.message);
  }
}
async function enviarStickerPropio(sticker) {
  $("panel-stickers").hidden = true;
  quitarCapa("stickers");
  if (!estado.conversacion) return;
  if (!estado.enLinea || navigator.onLine === false) {
    toast("Sin conexión: los stickers de foto no se pueden encolar.");
    return;
  }
  try {
    const blob = await (await fetch(sticker.dataUrl)).blob();
    await subirBlobCifrado(blob, "sticker.webp", "image/webp",
      { esSticker: true });
  } catch (e) {
    toast("No se pudo enviar el sticker: " + e.message);
  }
}
async function crearStickerDesdeFoto(evento) {
  const input = evento.target;
  const archivo = input.files && input.files[0];
  input.value = "";
  if (!archivo) return;
  if (!/^image\//.test(archivo.type)) {
    toast("Elige una imagen para el sticker.");
    return;
  }
  try {
    const url = URL.createObjectURL(archivo);
    const img = await new Promise((resolver, rechazar) => {
      const i = new Image();
      i.onload = () => resolver(i);
      i.onerror = rechazar;
      i.src = url;
    });
    // Recorte cuadrado centrado, 256px, WebP ligero.
    const lado = Math.min(img.naturalWidth, img.naturalHeight);
    const lienzo = document.createElement("canvas");
    lienzo.width = 256; lienzo.height = 256;
    lienzo.getContext("2d").drawImage(img,
      (img.naturalWidth - lado) / 2, (img.naturalHeight - lado) / 2,
      lado, lado, 0, 0, 256, 256);
    URL.revokeObjectURL(url);
    const dataUrl = lienzo.toDataURL("image/webp", 0.85);
    const lista = stickersPropios();
    lista.unshift({
      id: "st-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8),
      dataUrl,
    });
    guardarStickersPropios(lista);
    pintarPanelStickers();
    toast("Sticker guardado en tu colección.");
  } catch {
    toast("No se pudo crear el sticker.");
  }
}

async function enviarTexto(evento) {
  evento.preventDefault();
  const input = $("input-texto");
  const texto = input.value.trim();
  if (!texto || !estado.conversacion) return;
  const btnEnviar = $("btn-enviar");
  btnEnviar.disabled = true;
  try {
    if (!estado.enLinea || navigator.onLine === false) {
      encolarTexto(texto); // se envía solo al reconectar
      input.value = "";
      return;
    }
    await enviarPlanoCifrado({ texto });
    input.value = "";
  } catch (e) {
    if (e.esRed) {
      encolarTexto(texto);
      input.value = "";
    } else {
      toast(e.message); // el texto se queda en el input para reintentar
    }
  } finally {
    btnEnviar.disabled = false;
  }
}

// ─────────────── Efímeros ───────────────
// La expiración viaja como metadato (expira_en) para que el servidor borre
// las copias vencidas, y también dentro del plaintext cifrado para que el
// cliente oculte el mensaje aunque el servidor tarde en limpiar.
// Límite honesto: quien ya lo vio, le tomó captura o lo fotografió con
// otro teléfono lo conserva; efímero no es "imposible de guardar".
function claveEfimero() {
  const conv = estado.conversacion;
  if (!conv) return null;
  return "mensajeria.efimero." + (conv.modo === "sala" ? "sala" + conv.sala.id : "dm" + conv.amigo.id);
}
function cargarEfimero() {
  const clave = claveEfimero();
  estado.efimeroSegundos = clave ? Number(localStorage.getItem(clave) || 0) : 0;
  pintarEtiquetaEfimero();
}
function pintarEtiquetaEfimero() {
  const s = estado.efimeroSegundos;
  $("efimeros-etiqueta").textContent = !s ? "Mensajes normales"
    : "Se borran en " + (s < 86400 ? (s / 3600) + " hora" : (s / 86400) + " día(s)");
  $("btn-efimeros").classList.toggle("activo-efimero", !!s);
}
function expiraEnNuevo() {
  return estado.efimeroSegundos
    ? new Date(Date.now() + estado.efimeroSegundos * 1000).toISOString()
    : null;
}
function textoRestante(iso) {
  const ms = new Date(iso) - Date.now();
  if (ms <= 0) return "borrándose…";
  const min = Math.round(ms / 60000);
  if (min < 60) return "se borra en " + Math.max(min, 1) + " min";
  const h = Math.round(min / 60);
  if (h < 48) return "se borra en " + h + " h";
  return "se borra en " + Math.round(h / 24) + " días";
}

// ─────────────── Archivos cifrados (solo dentro de la app) ───────────────
// Foto/video/nota de voz/documento: se cifran en el teléfono antes de
// subir; el servidor guarda un blob opaco. La vista previa se descarga y
// abre en memoria (blob URL), sin URL pública ni guardado en galería.

const observadorPreviews = ("IntersectionObserver" in window)
  ? new IntersectionObserver((entradas) => {
      for (const e of entradas) {
        if (e.isIntersecting) {
          observadorPreviews.unobserve(e.target);
          e.target._cargarPreview && e.target._cargarPreview();
        }
      }
    }, { rootMargin: "200px" })
  : null;

async function urlArchivoEnMemoria(mensaje, plano) {
  const cifrado = await bajarArchivoCifrado(mensaje.archivo_id);
  const claro = await Cripto.descifrarArchivo(
    cifrado, plano.claveArchivoB64, plano.ivArchivoB64);
  const url = URL.createObjectURL(
    new Blob([claro], { type: plano.mime || "application/octet-stream" }));
  estado.urlsPreview.add(url);
  return url;
}

function tarjetaArchivo(mensaje, plano) {
  const mime = plano.mime || "";
  if (plano.esSticker) {
    const caja = el("div", "sticker-imagen");
    const espera = el("span", "spinner");
    caja.appendChild(espera);
    const cargar = async () => {
      try {
        const url = await urlArchivoEnMemoria(mensaje, plano);
        if (!caja.isConnected) return;
        const img = document.createElement("img");
        img.alt = "Sticker";
        img.draggable = false;
        img.src = url;
        img.addEventListener("contextmenu", (e) => e.preventDefault());
        caja.replaceChildren(img);
      } catch {
        caja.replaceChildren(el("span", "mini", "No se pudo descargar."));
      }
    };
    caja._cargarPreview = cargar;
    if (observadorPreviews) observadorPreviews.observe(caja);
    else cargar();
    return caja;
  }
  const esVideo = mime.startsWith("video/");
  const esFoto = mime.startsWith("image/");
  const esAudio = mime.startsWith("audio/") || plano.esNotaVoz;
  const tarjeta = el("div", "tarjeta-archivo" + (esFoto || esVideo ? " con-preview" : ""));

  if (esFoto || esVideo) {
    const preview = el("div", "preview-media");
    const espera = el("div", "preview-espera");
    espera.appendChild(el("span", "spinner"));
    espera.appendChild(el("span", null, "Descargando…"));
    preview.appendChild(espera);
    preview.title = "Toca para ver completo";
    preview.setAttribute("role", "button");
    preview.setAttribute("aria-label", esVideo ? "Ver video" : "Ver foto");
    let urlLista = null;
    preview.addEventListener("click", () => verArchivo(mensaje, plano, urlLista));
    preview._cargarPreview = async () => {
      try {
        urlLista = await urlArchivoEnMemoria(mensaje, plano);
        if (!preview.isConnected) return;
        let nodo;
        if (esVideo) {
          nodo = document.createElement("video");
          nodo.muted = true; nodo.playsInline = true; nodo.preload = "metadata";
          nodo.setAttribute("controlsList", "nodownload");
        } else {
          nodo = document.createElement("img");
          nodo.alt = plano.nombre || "Foto";
          nodo.draggable = false;
        }
        nodo.src = urlLista;
        nodo.addEventListener("contextmenu", (e) => e.preventDefault());
        preview.replaceChildren(nodo);
        if (esVideo) preview.appendChild(icono("play", "play-sobre"));
      } catch {
        preview.replaceChildren(el("div", "preview-espera", "No se pudo descargar. Toca para reintentar."));
        preview._cargarPreview = null;
      }
    };
    tarjeta.appendChild(preview);
    if (observadorPreviews) observadorPreviews.observe(preview);
    else preview._cargarPreview();
    return tarjeta;
  }

  if (esAudio) {
    const fila = el("div", "nota-voz");
    fila.appendChild(icono("mic", "chico"));
    const info = el("div", "info-archivo");
    info.appendChild(el("div", "titulo-archivo",
      "Nota de voz" + (plano.duracion ? " · " + formatearDuracion(plano.duracion) : "")));
    const estadoAudio = el("div", "nombre-archivo", "Descargando…");
    info.appendChild(estadoAudio);
    fila.appendChild(info);
    tarjeta.appendChild(fila);
    (async () => {
      try {
        const url = await urlArchivoEnMemoria(mensaje, plano);
        if (!tarjeta.isConnected) return;
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.preload = "metadata";
        audio.src = url;
        audio.setAttribute("controlsList", "nodownload");
        estadoAudio.replaceWith(audio);
      } catch {
        estadoAudio.textContent = "No se pudo descargar.";
      }
    })();
    return tarjeta;
  }

  // Documento u otro archivo: se descarga ya abierto solo si el usuario toca.
  tarjeta.appendChild(icono("doc"));
  const info = el("div", "info-archivo");
  info.appendChild(el("div", "titulo-archivo", plano.nombre || "Documento"));
  info.appendChild(el("div", "nombre-archivo", "Documento"));
  tarjeta.appendChild(info);
  const puedeDescargar = estado.permisoDescarga && estado.permisoDescarga.todos;
  const btnDescargar = boton(
    puedeDescargar ? "Descargar" : "Descarga no permitida",
    "primario pequeno", async () => {
      try {
        toast("Descargando…");
        const url = await urlArchivoDescargable(mensaje, plano);
        const a = document.createElement("a");
        a.href = url;
        a.download = plano.nombre || "documento";
        a.click();
      } catch (e) { toast("No se pudo descargar: " + e.message); }
    });
  btnDescargar.disabled = !puedeDescargar;
  tarjeta.appendChild(btnDescargar);
  return tarjeta;
}

function tarjetaUbicacion(plano) {
  const tarjeta = el("div", "tarjeta-archivo");
  tarjeta.appendChild(icono("place"));
  const info = el("div", "info-archivo");
  info.appendChild(el("div", "titulo-archivo", "Ubicación compartida"));
  info.appendChild(el("div", "nombre-archivo",
    Number(plano.lat).toFixed(5) + ", " + Number(plano.lng).toFixed(5)));
  tarjeta.appendChild(info);
  tarjeta.appendChild(boton("Ver en mapa", "primario pequeno", () => {
    window.open("https://www.google.com/maps?q=" + plano.lat + "," + plano.lng,
      "_blank", "noopener");
  }));
  return tarjeta;
}

function formatearDuracion(segundos) {
  const s = Math.max(0, Math.round(segundos || 0));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}

async function enviarPlanoCifrado(planoObj, opciones = {}) {
  const conv = opciones.conv || estado.conversacion;
  const destinatarios = await obtenerDestinatarios(conv);
  const segundos = opciones.efimeroSegundos != null
    ? opciones.efimeroSegundos : estado.efimeroSegundos;
  const expira = segundos
    ? new Date(Date.now() + segundos * 1000).toISOString() : null;
  if (expira) planoObj.expira_en = expira;
  const copias = await Cripto.cifrarParaDestinatarios(
    JSON.stringify(planoObj), destinatarios, contextoMensajes(conv));
  const body = { copias };
  if (expira) body.duracion_segundos = segundos; // solo uno: el servidor rechaza ambos
  const mensaje = await api(rutaConversacion("mensajes", conv),
    { method: "POST", body });
  if (mismaConversacion(conv, estado.conversacion)) pintarMensaje(mensaje, true);
  cargarConversaciones();
  return mensaje;
}

function pintarBurbujaSubiendo(nombre, mime, extra) {
  const conv = estado.conversacion;
  const burbuja = el("div", "mensaje propio pendiente subiendo-burbuja");
  const fila = el("div", "fila-subiendo");
  fila.appendChild(el("span", "spinner"));
  const que = extra && extra.esNotaVoz ? "nota de voz"
    : (mime || "").startsWith("image/") ? "foto"
    : (mime || "").startsWith("video/") ? "video"
    : (mime || "").startsWith("audio/") ? "audio" : "archivo";
  const info = el("div", "info-archivo");
  info.appendChild(el("div", "titulo-archivo", "Subiendo " + que + "…"));
  if (nombre && !(extra && extra.esNotaVoz)) {
    info.appendChild(el("div", "nombre-archivo", nombre));
  }
  fila.appendChild(info);
  burbuja.appendChild(fila);
  if (mismaConversacion(estado.conversacion, conv)) {
    quitarCargandoMensajes();
    $("mensajes").appendChild(burbuja);
    bajarChat(true);
  }
  return burbuja;
}

async function subirBlobCifrado(blob, nombre, mime, extra) {
  if (!estado.conversacion) return;
  const conv = estado.conversacion;
  $("subiendo").hidden = false;
  const burbujaSubiendo = pintarBurbujaSubiendo(nombre, mime, extra);
  try {
    const destinatarios = await obtenerDestinatarios(conv);
    const { bytesCifrados, claveArchivoB64, ivArchivoB64 } =
      await Cripto.cifrarArchivo(await blob.arrayBuffer());
    const segundosEfimero = extra && extra.efimeroSegundos != null
      ? extra.efimeroSegundos : estado.efimeroSegundos;
    const expira = segundosEfimero
      ? new Date(Date.now() + segundosEfimero * 1000).toISOString() : null;
    const extraPlano = { ...(extra || {}) };
    delete extraPlano.efimeroSegundos;
    const plano = {
      tipo: "archivo", mime, nombre, claveArchivoB64, ivArchivoB64,
      ...extraPlano,
    };
    if (expira) plano.expira_en = expira;
    const copias = await Cripto.cifrarParaDestinatarios(
      JSON.stringify(plano), destinatarios, contextoMensajes(conv));
    const formData = new FormData();
    formData.append("archivo",
      new Blob([bytesCifrados], { type: "application/octet-stream" }), "cifrado.bin");
    formData.append("copias", JSON.stringify(copias));
    if (expira) formData.append("duracion_segundos", String(segundosEfimero));
    const mensaje = await api(rutaConversacion("archivos", conv), {
      method: "POST", body: formData,
    });
    burbujaSubiendo.remove();
    if (mismaConversacion(estado.conversacion, conv)) {
      pintarMensaje(mensaje, true);
    }
    cargarConversaciones();
  } catch (e) {
    burbujaSubiendo.remove();
    toast("No se pudo subir: " + e.message);
  } finally {
    $("subiendo").hidden = true;
  }
}

async function subirArchivo(evento) {
  const input = evento.target;
  const archivo = input.files && input.files[0];
  input.value = "";
  if (!archivo) return;
  abrirPreviaArchivo(archivo); // selección -> previsualización -> enviar
}

async function compartirUbicacion() {
  if (!("geolocation" in navigator)) {
    toast("Este dispositivo no permite obtener la ubicación.");
    return;
  }
  toast("Obteniendo ubicación…");
  navigator.geolocation.getCurrentPosition(async (pos) => {
    try {
      await enviarPlanoCifrado({
        tipo: "ubicacion",
        lat: pos.coords.latitude,
        lng: pos.coords.longitude,
        precision: pos.coords.accuracy,
      });
    } catch (e) { toast(e.message); }
  }, () => toast("No se pudo obtener la ubicación. Revisa el permiso de ubicación."),
  { enableHighAccuracy: true, timeout: 15000 });
}

// ─────────────── Nota de voz ───────────────
const grabacion = { recorder: null, trozos: [], inicio: 0, temporizador: null, stream: null, cancelar: false };

async function iniciarGrabacion() {
  if (grabacion.recorder) return;
  if (!navigator.mediaDevices || !("MediaRecorder" in window)) {
    toast("Este dispositivo no permite grabar notas de voz.");
    return;
  }
  try {
    grabacion.stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    toast("No se pudo usar el micrófono. Revisa el permiso de micrófono.");
    return;
  }
  const mime = ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg"]
    .find((m) => MediaRecorder.isTypeSupported(m)) || "";
  grabacion.recorder = new MediaRecorder(grabacion.stream, mime ? { mimeType: mime } : undefined);
  grabacion.trozos = [];
  grabacion.cancelar = false;
  grabacion.recorder.addEventListener("dataavailable", (e) => {
    if (e.data && e.data.size) grabacion.trozos.push(e.data);
  });
  grabacion.recorder.addEventListener("stop", async () => {
    const duracion = (Date.now() - grabacion.inicio) / 1000;
    const tipo = grabacion.recorder.mimeType || mime || "audio/webm";
    const blob = new Blob(grabacion.trozos, { type: tipo });
    detenerGrabacionUI();
    if (grabacion.cancelar || !blob.size) return;
    const ext = tipo.includes("mp4") ? "m4a" : tipo.includes("ogg") ? "ogg" : "webm";
    await subirBlobCifrado(blob, "nota-de-voz." + ext, tipo.split(";")[0],
      { esNotaVoz: true, duracion: Math.round(duracion) });
  });
  grabacion.inicio = Date.now();
  grabacion.recorder.start();
  $("barra-grabacion").hidden = false;
  $("grabacion-tiempo").textContent = "0:00";
  grabacion.temporizador = setInterval(() => {
    $("grabacion-tiempo").textContent =
      formatearDuracion((Date.now() - grabacion.inicio) / 1000);
  }, 500);
}
function detenerGrabacionUI() {
  clearInterval(grabacion.temporizador);
  if (grabacion.stream) grabacion.stream.getTracks().forEach((t) => t.stop());
  grabacion.recorder = null;
  grabacion.stream = null;
  $("barra-grabacion").hidden = true;
}
function terminarGrabacion(cancelar) {
  if (!grabacion.recorder) return;
  grabacion.cancelar = !!cancelar;
  grabacion.recorder.stop();
}

/**
 * Muestra foto/video en el visor interno. Sin enlace de descarga, sin
 * abrir fuera, sin guardar en galería. (Las capturas de pantalla no se
 * pueden impedir; la nota del visor lo dice.)
 */
async function verArchivo(mensaje, plano, urlExistente) {
  try {
    if (!urlExistente) toast("Descargando…");
    const url = urlExistente || await urlArchivoEnMemoria(mensaje, plano);
    cerrarVisor();
    estado.visorUrl = url;
    const media = $("visor-media");
    media.replaceChildren();
    let nodo;
    if ((plano.mime || "").startsWith("video/")) {
      nodo = document.createElement("video");
      nodo.controls = true;
      nodo.playsInline = true;
      nodo.setAttribute("controlsList", "nodownload");
      nodo.autoplay = true;
    } else {
      nodo = document.createElement("img");
      nodo.alt = plano.nombre || "Foto";
      nodo.draggable = false;
    }
    nodo.src = estado.visorUrl;
    nodo.addEventListener("contextmenu", (e) => e.preventDefault());
    media.appendChild(nodo);
    $("visor-titulo").textContent = plano.nombre || "Archivo";
    estado.visorActual = { mensaje, plano };
    $("btn-descargar-visor").hidden =
      !(estado.permisoDescarga && estado.permisoDescarga.todos);
    $("visor").hidden = false;
    registrarCapa("visor", cerrarVisor);
  } catch (e) {
    toast("No se pudo abrir: " + e.message);
  }
}

function cerrarVisor() {
  quitarCapa("visor");
  const media = $("visor-media");
  const video = media.querySelector("video");
  if (video) video.pause();
  media.replaceChildren();
  // La URL puede ser la misma de la vista previa: no revocarla aquí,
  // se revoca al salir de la conversación (limpiarPreviews).
  estado.visorUrl = null;
  estado.visorActual = null;
  $("visor").hidden = true;
}

function limpiarPreviews() {
  for (const url of estado.urlsPreview) URL.revokeObjectURL(url);
  estado.urlsPreview.clear();
}

// ───────────────────────── Agenda cifrada ─────────────────────────

async function cargarEventos() {
  if (!estado.conversacion) return;
  try {
    estado.eventos = await api(rutaConversacion("eventos")) || [];
  } catch (e) {
    estado.eventos = [];
    if (e.status !== 401) toast(e.message);
  }
  pintarEventos();
}

/** Descifra mi copia de un evento; null si no se pudo. */
async function descifrarEvento(evento) {
  if (!evento || !evento.iv || !evento.ciphertext) return null;
  let contexto;
  if (evento.sala_id != null) {
    contexto = "evento:sala:" + evento.sala_id;
  } else if (evento.dm_con != null) {
    contexto = "evento:dm:" + Math.min(estado.usuario.id, evento.dm_con) +
      ":" + Math.max(estado.usuario.id, evento.dm_con);
  } else {
    contexto = contextoEventos();
  }
  const autorId = evento.creado_por;
  const candidatas = autorId === estado.usuario.id
    ? [estado.miClavePublica]
    : clavesConocidasDe(autorId);
  const conv = estado.conversacion;
  if (conv && autorId !== estado.usuario.id) {
    const conocido = conv.modo === "sala"
      ? conv.miembros.find((m) => m.id === autorId)
      : (conv.amigo.id === autorId ? conv.amigo : null);
    if (conocido && conocido.clave_publica &&
        !candidatas.includes(conocido.clave_publica)) {
      candidatas.unshift(conocido.clave_publica);
    }
  }
  for (const claveAutor of candidatas) {
    if (!claveAutor) continue;
    try {
      const plano = await Cripto.descifrarCopia(
        { iv: evento.iv, ciphertext: evento.ciphertext },
        claveAutor, contexto, autorId, estado.usuario.id);
      return JSON.parse(plano);
    } catch { /* probar la siguiente clave conocida */ }
  }
  return null;
}

function cuandoEs(iso) {
  const f = new Date(iso);
  if (isNaN(f)) return "";
  const texto = f.toLocaleString("es-MX", {
    weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
  });
  const diffMs = f - new Date();
  if (diffMs < 0) return texto + " · ya pasó";
  const minutos = Math.round(diffMs / 60000);
  if (minutos < 60) return texto + " · en " + Math.max(minutos, 1) + " min";
  const horas = Math.round(minutos / 60);
  if (horas < 48) return texto + " · en " + horas + " h";
  return texto + " · en " + Math.round(horas / 24) + " días";
}

async function pintarEventos() {
  const convAlPintar = estado.conversacion;
  const lista = $("lista-eventos");
  const ordenados = [...estado.eventos].sort(
    (a, b) => new Date(a.fecha_hora) - new Date(b.fecha_hora));
  // Descifrar todo antes de pintar para no reordenar la lista a mitad.
  const descifrados = [];
  for (const evento of ordenados) {
    descifrados.push({ evento, plano: await descifrarEvento(evento) });
  }
  if (estado.conversacion !== convAlPintar) return;
  lista.replaceChildren();
  $("eventos-vacio").hidden = descifrados.length > 0;
  // Banner en el chat si hay evento en las próximas 24 h.
  const proximo = descifrados.find(({ evento }) => {
    const diff = new Date(evento.fecha_hora) - Date.now();
    return diff > 0 && diff < 24 * 3600 * 1000;
  });
  estado.eventoCercano = proximo || null;
  pintarBannerEvento();
  const ahora = new Date();
  for (const { evento, plano } of descifrados) {
    const li = el("li", new Date(evento.fecha_hora) < ahora ? "pasado" : "");
    const info = el("div", "evento-info");
    info.appendChild(el("div", "titulo",
      plano ? plano.titulo : "Evento"));
    info.appendChild(el("div", "cuando", cuandoEs(evento.fecha_hora)));
    if (plano && plano.descripcion) {
      info.appendChild(el("div", "descripcion", plano.descripcion));
    } else if (!plano) {
      info.appendChild(el("div", "descripcion",
        "No se pudo abrir este evento."));
    }
    li.appendChild(info);
    if (evento.creado_por === estado.usuario.id) {
      const btn = botonIcono("delete", "", "fantasma", () =>
        borrarEvento(evento, plano ? plano.titulo : "evento"));
      btn.title = "Borrar evento";
      li.appendChild(btn);
    }
    lista.appendChild(li);
  }
}

function pintarBannerEvento() {
  const banner = $("banner-evento");
  const cercano = estado.eventoCercano;
  if (!cercano || new Date(cercano.evento.fecha_hora) <= new Date()) {
    banner.hidden = true;
    return;
  }
  const titulo = cercano.plano && cercano.plano.titulo
    ? cercano.plano.titulo : "Evento";
  banner.replaceChildren(icono("event", "chico"),
    el("span", null, titulo + " · " + cuandoEs(cercano.evento.fecha_hora)));
  banner.hidden = false;
}
setInterval(pintarBannerEvento, 60000);

async function crearEvento(evento) {
  evento.preventDefault();
  if (!estado.conversacion) return;
  const titulo = $("evento-titulo").value.trim();
  const descripcion = $("evento-descripcion").value.trim();
  const fechaLocal = $("evento-fecha").value; // "YYYY-MM-DDTHH:mm" local
  if (!titulo || !fechaLocal) return;
  try {
    const destinatarios = await obtenerDestinatarios();
    const copias = await Cripto.cifrarParaDestinatarios(
      JSON.stringify({ titulo, descripcion }), destinatarios, contextoEventos());
    await api(rutaConversacion("eventos"), {
      method: "POST",
      body: { fecha_hora: new Date(fechaLocal).toISOString(), copias },
    });
    $("form-evento").reset();
    await cargarEventos(); // el WS {tipo:"evento"} también refresca al otro
    toast("Evento agendado: " + titulo);
  } catch (e) {
    toast(e.message);
  }
}

async function borrarEvento(evento, titulo) {
  if (!confirm("¿Borrar el evento «" + titulo + "»?")) return;
  try {
    await api("/api/eventos/" + evento.id, { method: "DELETE" });
    estado.eventos = estado.eventos.filter((e) => e.id !== evento.id);
    pintarEventos();
  } catch (e) {
    toast(e.message);
  }
}

async function avisarRecordatorio(evento) {
  const plano = evento ? await descifrarEvento(evento) : null;
  const titulo = plano && plano.titulo ? plano.titulo : "Evento";
  const cuando = evento && evento.fecha_hora ? cuandoEs(evento.fecha_hora) : "";
  toast("Recordatorio: " + titulo + (cuando ? " (" + cuando + ")" : ""), "recordatorio");
  notificarSistema(titulo, cuando || "Recordatorio");
  const conv = estado.conversacion;
  if (conv && evento &&
      ((conv.modo === "sala" && evento.sala_id === conv.sala.id) ||
       (conv.modo === "dm" && evento.dm_con === conv.amigo.id))) {
    cargarEventos();
  }
}

// ───────────────────────── Presencia (grupo) ─────────────────────────

function pintarPresencia() {
  const otros = estado.presencia.filter((u) => !estado.usuario || u.id !== estado.usuario.id);
  const insignia = $("presencia-cuenta");
  insignia.textContent = String(otros.length);
  insignia.hidden = otros.length === 0;

  const lista = $("lista-presencia");
  lista.replaceChildren();
  $("presencia-vacio").hidden = otros.length > 0;
  const conv = estado.conversacion;
  for (const usuario of otros) {
    const li = el("li");
    li.appendChild(el("span", "presencia-punto"));
    const amigoPresente = estado.amigosDatos.amigos.find((a) => a.id === usuario.id);
    li.appendChild(avatarDe(usuario.nombre, usuario.id,
      amigoPresente && amigoPresente.tiene_foto));
    const info = el("div", "sala-info");
    info.appendChild(el("div", "nombre", usuario.nombre));
    info.appendChild(el("div", "mini", "En línea"));
    li.appendChild(info);
    const btn = botonIcono("call", "Llamar", "primario", () =>
      iniciarLlamada(usuario, conv && conv.modo === "sala" ? conv.sala.id : null));
    btn.disabled = llamada.estado !== "libre";
    li.appendChild(btn);
    lista.appendChild(li);
  }
}

// ───────────────────────── Llamada de audio WebRTC 1 a 1 ─────────────────────────
//
// Señalización por el mismo WebSocket, solo entre amigos:
// {tipo:"senal", para, sala_id, datos} con sala_id = grupo desde el que se
// llama o null si es desde Amigos/DM. datos = {clase: "invitacion"|
// "aceptar"|"rechazar"|"colgar"|"offer"|"answer"|"ice", sdp?, candidate?}.
//
// Flujo: quien llama manda "invitacion" → el otro acepta ("aceptar") →
// quien llamó crea la oferta SDP ("offer") → el otro responde ("answer") →
// ambos intercambian candidatos ICE ("ice") hasta conectar el audio.
// El audio va cifrado por WebRTC (DTLS-SRTP) entre los dos dispositivos.
//
// ICE: se pide a GET /api/ice antes de llamar (el servidor decide:
// ICE_SERVERS_JSON o, por defecto, STUN de Google + TURN público de
// OpenRelay para atravesar NAT simétrico/CGNAT, típico en datos
// móviles; solo con STUN la llamada no conectaba entre redes
// distintas). OpenRelay es para pruebas; para uso serio, TURN propio
// (coturn) en ICE_SERVERS_JSON de Render. Si /api/ice falla, fallback
// local con la misma lista por defecto.

const ICE_POR_DEFECTO = [
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun1.l.google.com:19302" },
  {
    urls: [
      "turn:openrelay.metered.ca:80",
      "turn:openrelay.metered.ca:443",
      "turn:openrelay.metered.ca:443?transport=tcp",
    ],
    username: "openrelayproject",
    credential: "openrelayproject",
  },
];
let cacheIce = { servidores: null, en: 0 };
async function obtenerIceServers() {
  if (cacheIce.servidores && Date.now() - cacheIce.en < 10 * 60 * 1000) {
    return cacheIce.servidores;
  }
  try {
    const datos = await api("/api/ice");
    if (datos && Array.isArray(datos.iceServers) && datos.iceServers.length) {
      cacheIce = { servidores: datos.iceServers, en: Date.now() };
      return cacheIce.servidores;
    }
    throw new Error("sin iceServers");
  } catch {
    return ICE_POR_DEFECTO;
  }
}

const llamada = {
  estado: "libre", // libre | llamando | entrante | en-curso
  parId: null,
  parNombre: "",
  salaId: null,
  pc: null,
  streamLocal: null,
  candidatosPendientes: [], // ICE recibidos antes de tener remoteDescription
  silenciado: false,
  temporizador: null,       // timeout si no contestan
  temporizadorConexion: null, // timeout si acepta pero no conecta
  temporizadorDesconexion: null, // gracia ante "disconnected" transitorio
  iceServers: null,
  inicio: null,
  intervaloDuracion: null,
};

function enviarSenal(para, datos) {
  return enviarWS({ tipo: "senal", para, sala_id: llamada.salaId, datos });
}

/*
 * Puente con el foreground service de Android (audio en segundo plano).
 * Invoca los comandos Rust start_call_service / stop_call_service de
 * src-tauri/src/lib.rs. Hoy esos comandos solo registran (loguean): falta
 * conectar el puente Rust→Kotlin con CallForegroundService
 * (ver app/android-fuente/). En navegador/escritorio no hay __TAURI__ y
 * esto no hace nada. El frontend ya está listo: al conectar el puente
 * nativo no hay que tocar este código.
 */
function puenteServicioLlamada(iniciar) {
  const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  if (!invoke) return;
  invoke(iniciar ? "start_call_service" : "stop_call_service").catch(() => {});
}

async function obtenerMicrofono() {
  // Requiere contexto seguro (https o localhost) y permiso RECORD_AUDIO en Android.
  return navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
  });
}

function crearPeerConnection() {
  const pc = new RTCPeerConnection({
    iceServers: llamada.iceServers || ICE_POR_DEFECTO,
  });
  for (const pista of llamada.streamLocal.getAudioTracks()) {
    pc.addTrack(pista, llamada.streamLocal);
  }
  pc.ontrack = (ev) => {
    const audio = $("audio-remoto");
    audio.srcObject = (ev.streams && ev.streams[0]) ||
      new MediaStream([ev.track]);
    audio.play().catch(() => {
      // Autoplay bloqueado: reintentar al tocar la pantalla de llamada.
      $("pantalla-llamada").addEventListener("click",
        () => audio.play().catch(() => {}), { once: true });
    });
  };
  pc.onicecandidate = (ev) => {
    if (ev.candidate) {
      const m = / typ (\w+)/.exec(ev.candidate.candidate || "");
      if (m) registrarDiagnostico("Candidato local: " + m[1]);
      enviarSenal(llamada.parId, { clase: "ice", candidate: ev.candidate.toJSON() });
    }
  };
  pc.onicecandidateerror = (ev) => {
    registrarDiagnostico("Error ICE " + (ev.errorCode || "") + " " + (ev.url || ""));
  };
  pc.oniceconnectionstatechange = () => {
    registrarDiagnostico("ICE: " + pc.iceConnectionState);
    if (pc.iceConnectionState === "checking") {
      $("llamada-estado").textContent = "Conectando…";
    }
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === "connected") {
      clearTimeout(llamada.temporizadorDesconexion);
      llamadaConectada();
    }
    if (pc.connectionState === "disconnected" && llamada.estado === "en-curso") {
      // "disconnected" suele ser transitorio (cambio de red, túnel):
      // antes esto colgaba la llamada al instante. Gracia de 10 s.
      $("llamada-estado").textContent = "Reconectando…";
      clearTimeout(llamada.temporizadorDesconexion);
      llamada.temporizadorDesconexion = setTimeout(async () => {
        if (llamada.pc === pc && pc.connectionState !== "connected" &&
            llamada.estado === "en-curso") {
          // Último intento: ICE restart (solo quien llamó re-oferta;
          // el otro lado responde a la nueva oferta).
          if (llamada.soyQuienLlama && !llamada.reinicioIntentado) {
            llamada.reinicioIntentado = true;
            registrarDiagnostico("ICE restart…");
            try {
              const oferta = await pc.createOffer({ iceRestart: true });
              await pc.setLocalDescription(oferta);
              enviarSenal(llamada.parId,
                { clase: "offer", sdp: pc.localDescription.toJSON(), reinicio: true });
              llamada.temporizadorDesconexion = setTimeout(() => {
                if (llamada.pc === pc && pc.connectionState !== "connected") {
                  toast("La llamada se cortó (red).");
                  terminarLlamada(false);
                }
              }, 10000);
              return;
            } catch { /* cae al corte */ }
          }
          toast("La llamada se cortó (red).");
          terminarLlamada(false);
        }
      }, 10000);
    }
    if (["failed", "closed"].includes(pc.connectionState) &&
        llamada.estado === "en-curso") {
      registrarDiagnostico("Conexión falló: " + pc.connectionState);
      toast("No conectó: la red de alguno bloquea la llamada (NAT). " +
        "Prueba con wifi o revisa el diagnóstico en Perfil.");
      terminarLlamada(false);
    }
  };
  llamada.pc = pc;
  return pc;
}

async function aplicarCandidatosPendientes() {
  const pendientes = llamada.candidatosPendientes;
  llamada.candidatosPendientes = [];
  for (const c of pendientes) {
    try { await llamada.pc.addIceCandidate(c); } catch { /* candidato obsoleto */ }
  }
}

// ── Saliente (desde Amigos, DM o presencia del grupo) ──

async function iniciarLlamada(usuario, salaId) {
  if (llamada.estado !== "libre") return;
  if (!estado.enLinea) {
    toast("Sin conexión: no se puede llamar.");
    return;
  }
  try {
    llamada.streamLocal = await obtenerMicrofono();
  } catch (e) {
    registrarDiagnostico("Micrófono: " + (e.name || e.message));
    toast("Sin micrófono: revisa el permiso de micrófono de la app.");
    return;
  }
  llamada.iceServers = await obtenerIceServers();
  llamada.estado = "llamando";
  llamada.soyQuienLlama = true;
  llamada.reinicioIntentado = false;
  registrarDiagnostico("Llamando a " + usuario.nombre);
  llamada.parId = usuario.id;
  llamada.parNombre = usuario.nombre;
  llamada.salaId = salaId != null ? salaId : null;
  mostrarPantallaLlamada("Llamando…");
  if (!enviarSenal(usuario.id, { clase: "invitacion" })) {
    toast("Sin conexión: no se pudo llamar.");
    limpiarLlamada();
    return;
  }
  llamada.temporizador = setTimeout(() => {
    toast(llamada.parNombre + " no contestó.");
    terminarLlamada(true);
  }, 45000);
  pintarPresencia();
  pintarAmigos();
  actualizarBotonLlamarDM();
}

// ── Entrante ──

function llamadaEntrante(de, deNombre, salaId) {
  if (llamada.estado !== "libre") {
    // Ocupado: rechazar automáticamente sin interrumpir la llamada actual.
    enviarWS({ tipo: "senal", para: de, sala_id: salaId, datos: { clase: "rechazar" } });
    return;
  }
  llamada.estado = "entrante";
  llamada.parId = de;
  llamada.parNombre = deNombre || "Alguien";
  llamada.salaId = salaId != null ? salaId : null;
  $("entrante-nombre").textContent = llamada.parNombre;
  $("modal-entrante").hidden = false;
  sonarTimbre();
  notificarSistema(llamada.parNombre, "Llamada entrante…");
}

async function aceptarLlamada() {
  $("modal-entrante").hidden = true;
  try {
    llamada.streamLocal = await obtenerMicrofono();
  } catch {
    toast("No se pudo acceder al micrófono. Revisa el permiso.");
    enviarSenal(llamada.parId, { clase: "rechazar" });
    limpiarLlamada();
    return;
  }
  llamada.iceServers = await obtenerIceServers();
  llamada.estado = "en-curso";
  llamada.soyQuienLlama = false;
  llamada.reinicioIntentado = false;
  registrarDiagnostico("Aceptada, conectando…");
  mostrarPantallaLlamada("Conectando…");
  puenteServicioLlamada(true);
  armarTimeoutConexion();
  enviarSenal(llamada.parId, { clase: "aceptar" });
  // La oferta SDP llega enseguida por señalización (clase "offer").
}

function rechazarLlamada() {
  $("modal-entrante").hidden = true;
  enviarSenal(llamada.parId, { clase: "rechazar" });
  limpiarLlamada();
}

// ── Señalización recibida ──

async function manejarSenal({ de, de_nombre, sala_id, datos }) {
  if (!datos || !datos.clase) return;
  switch (datos.clase) {
    case "invitacion":
      llamadaEntrante(de, de_nombre, sala_id);
      break;

    case "aceptar": // nos aceptaron: ahora sí, oferta SDP
      if (llamada.estado !== "llamando" || de !== llamada.parId) return;
      clearTimeout(llamada.temporizador);
      llamada.estado = "en-curso";
      $("llamada-estado").textContent = "Conectando…";
      puenteServicioLlamada(true);
      armarTimeoutConexion();
      try {
        const pc = crearPeerConnection();
        const oferta = await pc.createOffer();
        await pc.setLocalDescription(oferta);
        registrarDiagnostico("Oferta enviada");
        enviarSenal(de, { clase: "offer", sdp: pc.localDescription.toJSON() });
      } catch {
        toast("No se pudo iniciar la llamada.");
        terminarLlamada(true);
      }
      break;

    case "offer": // aceptamos antes; respondemos con answer
      if (llamada.estado !== "en-curso" || de !== llamada.parId) return;
      try {
        const pc = (datos.reinicio && llamada.pc) ? llamada.pc
          : crearPeerConnection();
        registrarDiagnostico(datos.reinicio ? "Oferta de reinicio recibida"
          : "Oferta recibida");
        await pc.setRemoteDescription(datos.sdp);
        await aplicarCandidatosPendientes();
        const respuesta = await pc.createAnswer();
        registrarDiagnostico("Respuesta enviada");
        await pc.setLocalDescription(respuesta);
        enviarSenal(de, { clase: "answer", sdp: pc.localDescription.toJSON() });
      } catch {
        toast("No se pudo conectar la llamada.");
        terminarLlamada(true);
      }
      break;

    case "answer":
      if (!llamada.pc || de !== llamada.parId) return;
      try {
        await llamada.pc.setRemoteDescription(datos.sdp);
        await aplicarCandidatosPendientes();
      } catch { /* answer duplicada u obsoleta */ }
      break;

    case "ice":
      if (de !== llamada.parId || !datos.candidate) return;
      if (llamada.pc && llamada.pc.remoteDescription) {
        try { await llamada.pc.addIceCandidate(datos.candidate); } catch { /* obsoleto */ }
      } else {
        llamada.candidatosPendientes.push(datos.candidate);
      }
      break;

    case "rechazar":
      if (llamada.estado === "llamando" && de === llamada.parId) {
        toast(llamada.parNombre + " rechazó la llamada.");
        limpiarLlamada();
      }
      break;

    case "colgar":
      if (de === llamada.parId && llamada.estado !== "libre") {
        toast("La llamada terminó.");
        limpiarLlamada();
      }
      break;
  }
}

// ── Pantalla y cierre ──

function armarTimeoutConexion() {
  clearTimeout(llamada.temporizadorConexion);
  llamada.temporizadorConexion = setTimeout(() => {
    if (llamada.estado === "en-curso" && !llamada.inicio) {
      registrarDiagnostico("Timeout sin conectar (30 s)");
      toast("No conectó en 30 s: puede ser la red/NAT de alguno. " +
        "Diagnóstico en Perfil.");
      terminarLlamada(true);
    }
  }, 30000);
}

function mostrarPantallaLlamada(textoEstado) {
  $("llamada-nombre").textContent = llamada.parNombre;
  $("llamada-estado").textContent = textoEstado;
  llamada.silenciado = false;
  $("btn-mute").textContent = "Silenciar";
  $("pantalla-llamada").hidden = false;
}

function llamadaConectada() {
  if (llamada.inicio) return;
  clearTimeout(llamada.temporizadorConexion);
  registrarDiagnostico("Conectada ✓");
  if (llamada.pc) {
    parIceSeleccionado(llamada.pc).then((par) => {
      if (par) registrarDiagnostico(
        "Ruta: " + par.local + " ↔ " + par.remoto +
        (par.local === "relay" || par.remoto === "relay" ? " (TURN)" : ""));
    });
  }
  llamada.inicio = Date.now();
  const pintarDuracion = () => {
    const seg = Math.floor((Date.now() - llamada.inicio) / 1000);
    const mm = String(Math.floor(seg / 60)).padStart(2, "0");
    const ss = String(seg % 60).padStart(2, "0");
    $("llamada-estado").textContent = "En llamada · " + mm + ":" + ss;
  };
  pintarDuracion();
  llamada.intervaloDuracion = setInterval(pintarDuracion, 1000);
}

function alternarMute() {
  if (!llamada.streamLocal) return;
  llamada.silenciado = !llamada.silenciado;
  for (const pista of llamada.streamLocal.getAudioTracks()) pista.enabled = !llamada.silenciado;
  $("btn-mute").textContent = llamada.silenciado ? "Activar micrófono" : "Silenciar";
}

/** Cuelga avisando al otro (si avisar=true) y limpia todo. */
function terminarLlamada(avisar) {
  if (avisar && llamada.parId != null) enviarSenal(llamada.parId, { clase: "colgar" });
  limpiarLlamada();
}

function limpiarLlamada() {
  clearTimeout(llamada.temporizador);
  clearTimeout(llamada.temporizadorConexion);
  clearTimeout(llamada.temporizadorDesconexion);
  clearInterval(llamada.intervaloDuracion);
  if (llamada.pc) llamada.pc.close();
  if (llamada.streamLocal) for (const p of llamada.streamLocal.getTracks()) p.stop();
  $("audio-remoto").srcObject = null;
  $("pantalla-llamada").hidden = true;
  $("modal-entrante").hidden = true;
  puenteServicioLlamada(false);
  Object.assign(llamada, {
    estado: "libre", parId: null, parNombre: "", salaId: null, pc: null,
    streamLocal: null, candidatosPendientes: [], silenciado: false,
    temporizador: null, temporizadorConexion: null,
    temporizadorDesconexion: null, iceServers: null,
    inicio: null, intervaloDuracion: null,
    soyQuienLlama: false, reinicioIntentado: false,
  });
  pintarPresencia();
  pintarAmigos();
  actualizarBotonLlamarDM();
}


// ───────────────── v0.5.0: capas, info, previa, apariencia ─────────────────

// Botón atrás del SO: cierra capas (modales/paneles), luego sale de la
// conversación, luego vuelve a Chats y solo en la raíz sale de la app.
const capasAtras = [];
function registrarCapa(nombre, cerrar) {
  if (capasAtras.some((c) => c.nombre === nombre)) return;
  capasAtras.push({ nombre, cerrar });
  try { history.pushState({ capa: nombre }, ""); } catch { /* sin history */ }
}
function quitarCapa(nombre) {
  const i = capasAtras.findIndex((c) => c.nombre === nombre);
  if (i >= 0) capasAtras.splice(i, 1);
}
function cerrarCapa(nombre) {
  const capa = capasAtras.find((c) => c.nombre === nombre);
  quitarCapa(nombre);
  if (capa) capa.cerrar();
}
window.addEventListener("popstate", () => {
  const capa = capasAtras.pop();
  if (capa) { capa.cerrar(); return; }
  if (!$("vista-sala").hidden && estado.conversacion) {
    volverAChats();
    try { history.pushState({ base: true }, ""); } catch { /* */ }
    return;
  }
  if (!$("vista-principal").hidden && estado.seccion !== "chats") {
    cambiarSeccion("chats");
    try { history.pushState({ base: true }, ""); } catch { /* */ }
    return;
  }
  // Raíz: el siguiente atrás sale/minimiza (comportamiento del SO).
});

// ── Permiso de descarga (ambos propietarios) ──
async function cargarPermisoDescarga() {
  estado.permisoDescarga = null;
  if (!estado.conversacion) return;
  try {
    estado.permisoDescarga =
      await api(rutaConversacion("permiso-descarga"));
  } catch { estado.permisoDescarga = null; }
  pintarPermisoDescarga();
}
function pintarPermisoDescarga() {
  const caja = $("descarga-estado");
  const interruptor = $("descarga-mi-permiso");
  if (!caja || !interruptor) return;
  const p = estado.permisoDescarga;
  if (!p) { caja.textContent = "Sin conexión."; interruptor.disabled = true; return; }
  interruptor.disabled = false;
  interruptor.checked = !!p.mi_permiso;
  caja.textContent = p.todos
    ? "Descarga: activada por todos."
    : !p.mi_permiso
      ? "Descarga: falta tu permiso."
      : "Descarga: falta el permiso de " +
        (p.faltan === 1 ? "la otra persona." : p.faltan + " personas.");
}
async function cambiarPermisoDescarga() {
  if (!estado.conversacion) return;
  try {
    estado.permisoDescarga = await api(rutaConversacion("permiso-descarga"), {
      method: "POST", body: { permitir: $("descarga-mi-permiso").checked },
    });
    toast(estado.permisoDescarga.todos
      ? "Descarga activada para todos."
      : "Tu permiso quedó guardado.");
  } catch (e) { toast(e.message); }
  pintarPermisoDescarga();
}
async function urlArchivoDescargable(mensaje, plano) {
  const cifrado = await bajarArchivoCifrado(mensaje.archivo_id, true);
  const claro = await Cripto.descifrarArchivo(
    cifrado, plano.claveArchivoB64, plano.ivArchivoB64);
  return URL.createObjectURL(
    new Blob([claro], { type: plano.mime || "application/octet-stream" }));
}
async function descargarDesdeVisor() {
  const actual = estado.visorActual;
  if (!actual) return;
  try {
    toast("Descargando…");
    const url = await urlArchivoDescargable(actual.mensaje, actual.plano);
    const a = document.createElement("a");
    a.href = url;
    a.download = actual.plano.nombre || "archivo";
    a.click();
  } catch (e) { toast("No se pudo descargar: " + e.message); }
}

// ── Info del chat: perfil, miembros, multimedia ──
let contactoActual = null;
async function abrirPerfilContacto(usuario) {
  if (!usuario) return;
  contactoActual = usuario;
  $("contacto-avatar").replaceChildren(
    avatarDe(usuario.nombre, usuario.id, usuario.tiene_foto));
  $("contacto-nombre").textContent = usuario.nombre || "";
  const esAmigo = estado.amigosDatos.amigos.some((a) => a.id === usuario.id);
  $("contacto-id").textContent =
    esAmigo && usuario.codigo_publico ? usuario.codigo_publico : "";
  let huella = "";
  const registro = estado.registroClaves[usuario.id];
  if (registro && registro.huellaActual) huella = registro.huellaActual;
  else if (usuario.clave_publica) {
    try { huella = await Cripto.huellaDeClavePublica(usuario.clave_publica); }
    catch { huella = ""; }
  }
  $("contacto-huella").textContent = huella ? "Huella: " + huella : "";
  $("btn-contacto-llamar").hidden =
    !esAmigo || (estado.usuario && usuario.id === estado.usuario.id);
  $("modal-perfil-contacto").hidden = false;
  registrarCapa("perfil-contacto", () => {
    $("modal-perfil-contacto").hidden = true;
  });
}
function pintarInfoChat() {
  const conv = estado.conversacion;
  if (!conv) return;
  const caja = $("info-perfil");
  caja.replaceChildren();
  if (conv.modo === "dm") {
    const tarjeta = el("div", "tarjeta centrado");
    tarjeta.appendChild(avatarDe(conv.amigo.nombre, conv.amigo.id, conv.amigo.tiene_foto));
    tarjeta.appendChild(el("h3", null, conv.amigo.nombre));
    const btn = boton("Ver perfil", "primario pequeno",
      () => abrirPerfilContacto(conv.amigo));
    tarjeta.appendChild(btn);
    caja.appendChild(tarjeta);
  } else {
    caja.appendChild(el("h3", "seccion",
      "Miembros (" + (conv.miembros || []).length + ")"));
    const lista = el("ul", "lista-personas");
    for (const miembro of conv.miembros || []) {
      const fila = filaPersona(miembro, { foto: true });
      fila.style.cursor = "pointer";
      fila.title = "Ver perfil";
      fila.addEventListener("click", () => abrirPerfilContacto(miembro));
      lista.appendChild(fila);
    }
    caja.appendChild(lista);
  }
  pintarPermisoDescarga();
  pintarMultimediaCompartida();
}
function pintarMultimediaCompartida() {
  const conv = estado.conversacion;
  const rejilla = $("rejilla-multimedia");
  rejilla.replaceChildren();
  if (!conv) return;
  const cache = leerCache("mensajes", claveConvCache(conv)) || [];
  const archivos = cache.filter((m) => m.archivo_id && m.plano_cache &&
    m.plano_cache.tipo === "archivo" && !m.plano_cache.esSticker);
  $("multimedia-vacia").hidden = archivos.length > 0;
  for (const m of archivos.slice().reverse()) {
    const plano = m.plano_cache;
    const celda = el("button", "celda");
    celda.type = "button";
    const mime = plano.mime || "";
    if (mime.startsWith("image/") || mime.startsWith("video/")) {
      celda.appendChild(el("span", "spinner"));
      urlArchivoEnMemoria(m, plano).then((url) => {
        if (!celda.isConnected) return;
        const nodo = document.createElement(
          mime.startsWith("video/") ? "video" : "img");
        nodo.src = url;
        nodo.muted = true; nodo.playsInline = true; nodo.preload = "metadata";
        celda.replaceChildren(nodo);
      }).catch(() => celda.replaceChildren(el("span", "mini", "No se pudo cargar")));
      celda.addEventListener("click", () => verArchivo(m, plano));
    } else {
      celda.classList.add("celda-doc");
      celda.appendChild(icono(plano.esNotaVoz ? "mic" : "doc"));
      celda.appendChild(el("span", null,
        plano.esNotaVoz ? "Nota de voz" : (plano.nombre || "Documento")));
      celda.addEventListener("click", () =>
        toast("Ábrelo desde el mensaje en el chat."));
    }
    rejilla.appendChild(celda);
  }
}

// ── Previsualización de archivo antes de enviar ──
const previa = { archivo: null, url: null, rotacion: 0, cuadrado: false };
function abrirPreviaArchivo(archivo) {
  previa.archivo = archivo;
  previa.rotacion = 0;
  previa.cuadrado = false;
  $("btn-previa-cuadrado").setAttribute("aria-pressed", "false");
  if (previa.url) URL.revokeObjectURL(previa.url);
  previa.url = URL.createObjectURL(archivo);
  const mime = archivo.type || "";
  const media = $("previa-media");
  media.replaceChildren();
  $("previa-titulo").textContent = archivo.name || "Enviar archivo";
  $("previa-ajustes").hidden = !mime.startsWith("image/");
  if (mime.startsWith("image/")) {
    const img = document.createElement("img");
    img.src = previa.url; img.alt = archivo.name || "Foto";
    media.appendChild(img);
  } else if (mime.startsWith("video/")) {
    const video = document.createElement("video");
    video.src = previa.url; video.controls = true; video.playsInline = true;
    media.appendChild(video);
  } else {
    media.appendChild(el("div", "centrado",
      (archivo.name || "Documento") + " · " +
      Math.max(1, Math.round(archivo.size / 1024)) + " KB"));
  }
  $("previa-texto").value = "";
  $("previa-efimero").value = String(estado.efimeroSegundos || 0);
  $("modal-previa").hidden = false;
  registrarCapa("previa", cerrarPreviaArchivo);
}
function cerrarPreviaArchivo() {
  $("modal-previa").hidden = true;
  quitarCapa("previa");
  if (previa.url) URL.revokeObjectURL(previa.url);
  previa.url = null;
  previa.archivo = null;
}
async function procesarFotoPrevia(archivo) {
  if (!previa.rotacion && !previa.cuadrado) return archivo;
  const bitmap = await createImageBitmap(archivo);
  const rot = ((previa.rotacion % 360) + 360) % 360;
  const girado = rot === 90 || rot === 270;
  let ancho = girado ? bitmap.height : bitmap.width;
  let alto = girado ? bitmap.width : bitmap.height;
  const lienzo = document.createElement("canvas");
  lienzo.width = ancho; lienzo.height = alto;
  const ctx = lienzo.getContext("2d");
  ctx.translate(ancho / 2, alto / 2);
  ctx.rotate(rot * Math.PI / 180);
  ctx.drawImage(bitmap, -bitmap.width / 2, -bitmap.height / 2);
  let salida = lienzo;
  if (previa.cuadrado) {
    const lado = Math.min(ancho, alto);
    salida = document.createElement("canvas");
    salida.width = lado; salida.height = lado;
    salida.getContext("2d").drawImage(lienzo,
      (ancho - lado) / 2, (alto - lado) / 2, lado, lado, 0, 0, lado, lado);
  }
  return new Promise((resolve) =>
    salida.toBlob((b) => resolve(b || archivo), "image/jpeg", 0.9));
}
async function enviarPreviaArchivo() {
  const archivo = previa.archivo;
  if (!archivo) return;
  const texto = $("previa-texto").value.trim();
  const efimeroSegundos = Number($("previa-efimero").value || 0);
  const restaurar = ponerCargando($("btn-enviar-previa"), "Enviando…");
  try {
    let blob = archivo;
    let nombre = archivo.name;
    let mime = archivo.type || "application/octet-stream";
    if (mime.startsWith("image/") && (previa.rotacion || previa.cuadrado)) {
      blob = await procesarFotoPrevia(archivo);
      mime = "image/jpeg";
      nombre = (nombre || "foto").replace(/\.[^.]+$/, "") + ".jpg";
    }
    cerrarPreviaArchivo();
    await subirBlobCifrado(blob, nombre, mime,
      { efimeroSegundos, ...(texto ? { texto } : {}) });
  } catch (e) {
    toast("No se pudo enviar: " + e.message);
  } finally { restaurar(); }
}

// ── Apariencia: fondo, burbujas, transparencia, difuminado ──
const FONDOS = ["", "#0f1115", "#14213d", "#1d2b1f", "#2b1d2e", "#33241a",
  "linear-gradient(160deg,#1b2340,#0f1115)",
  "linear-gradient(160deg,#123332,#0f1115)",
  "linear-gradient(160deg,#3a1c40,#14101f)"];
const COLORES_BURBUJA = ["#2b4a8f", "#1f6f5b", "#7a3b69", "#8f5a2b",
  "#374151", "#1f232e", "#5b4a8f", "#8f2b3a"];
function leerApariencia() {
  try {
    return JSON.parse(localStorage.getItem("chatfriends.apariencia") || "{}");
  } catch { return {}; }
}
function guardarApariencia(a) {
  try { localStorage.setItem("chatfriends.apariencia", JSON.stringify(a)); }
  catch { toast("La foto de fondo es muy grande para guardarla."); }
}
function rgbaDe(hex, alfa) {
  const n = parseInt(hex.slice(1), 16);
  return "rgba(" + ((n >> 16) & 255) + "," + ((n >> 8) & 255) + "," +
    (n & 255) + "," + alfa + ")";
}
function aplicarApariencia() {
  const a = leerApariencia();
  const raiz = document.documentElement.style;
  const fondo = a.fondoFoto
    ? "url(" + a.fondoFoto + ")"
    : a.fondo
      ? (a.fondo.startsWith("linear") ? a.fondo : "linear-gradient(" + a.fondo + "," + a.fondo + ")")
      : "none";
  raiz.setProperty("--fondo-chat", fondo);
  const alfa = 1 - (a.transparencia || 0) / 100;
  raiz.setProperty("--burbuja-propia-bg",
    rgbaDe(a.propia || "#2b4a8f", alfa));
  raiz.setProperty("--burbuja-ajena-bg",
    rgbaDe(a.ajena || "#1f232e", alfa));
  raiz.setProperty("--difuminado-burbuja", (a.difuminado || 0) + "px");
  const tr = $("apariencia-transparencia");
  const di = $("apariencia-difuminado");
  if (tr) tr.value = String(a.transparencia || 0);
  if (di) di.value = String(a.difuminado || 0);
  pintarPaletasApariencia();
}
function pintarPaletasApariencia() {
  const a = leerApariencia();
  const pintar = (id, valores, actual, alElegir) => {
    const caja = $(id);
    if (!caja) return;
    caja.replaceChildren();
    for (const valor of valores) {
      const b = el("button");
      b.type = "button";
      b.style.background = valor || "var(--fondo)";
      b.classList.toggle("activo", (actual || "") === valor);
      b.setAttribute("aria-label", valor || "Sin fondo");
      b.addEventListener("click", () => alElegir(valor));
      caja.appendChild(b);
    }
  };
  pintar("paleta-fondo", FONDOS, a.fondoFoto ? "__foto" : (a.fondo || ""),
    (valor) => {
      const ap = leerApariencia();
      ap.fondo = valor; delete ap.fondoFoto;
      guardarApariencia(ap); aplicarApariencia();
    });
  pintar("paleta-propia", COLORES_BURBUJA, a.propia || "#2b4a8f", (valor) => {
    const ap = leerApariencia(); ap.propia = valor;
    guardarApariencia(ap); aplicarApariencia();
  });
  pintar("paleta-ajena", COLORES_BURBUJA, a.ajena || "#1f232e", (valor) => {
    const ap = leerApariencia(); ap.ajena = valor;
    guardarApariencia(ap); aplicarApariencia();
  });
}
async function ponerFondoFoto(evento) {
  const archivo = evento.target.files && evento.target.files[0];
  evento.target.value = "";
  if (!archivo) return;
  try {
    const bitmap = await createImageBitmap(archivo);
    const escala = Math.min(1, 900 / Math.max(bitmap.width, bitmap.height));
    const lienzo = document.createElement("canvas");
    lienzo.width = Math.round(bitmap.width * escala);
    lienzo.height = Math.round(bitmap.height * escala);
    lienzo.getContext("2d").drawImage(bitmap, 0, 0, lienzo.width, lienzo.height);
    const ap = leerApariencia();
    ap.fondoFoto = lienzo.toDataURL("image/jpeg", 0.82);
    guardarApariencia(ap);
    aplicarApariencia();
  } catch { toast("No se pudo usar esa foto."); }
}

// ── Diagnóstico de llamada ──
const diagnosticoLlamada = [];
function registrarDiagnostico(texto) {
  const hora = new Date().toLocaleTimeString("es-MX", { hour12: false });
  diagnosticoLlamada.push(hora + " " + texto);
  while (diagnosticoLlamada.length > 30) diagnosticoLlamada.shift();
  const caja = $("diagnostico-llamada");
  if (caja) caja.textContent = diagnosticoLlamada.join("\n");
  const linea = $("llamada-diagnostico");
  if (linea && llamada.estado !== "libre") linea.textContent = texto;
}
async function parIceSeleccionado(pc) {
  try {
    const stats = await pc.getStats();
    let par = null;
    stats.forEach((r) => {
      if (r.type === "candidate-pair" &&
          (r.selected || r.state === "succeeded")) par = r;
    });
    if (!par) return null;
    const local = stats.get(par.localCandidateId);
    const remoto = stats.get(par.remoteCandidateId);
    return {
      local: local && local.candidateType,
      remoto: remoto && remoto.candidateType,
    };
  } catch { return null; }
}
async function probarIce() {
  const restaurar = ponerCargando($("btn-probar-ice"), "Probando…");
  try {
    const servidores = await obtenerIceServers();
    const hayTurn = JSON.stringify(servidores).includes("turn:");
    registrarDiagnostico("ICE: " + servidores.length +
      " servidores, TURN " + (hayTurn ? "sí" : "NO"));
    const pc = new RTCPeerConnection({ iceServers: servidores });
    pc.createDataChannel("prueba");
    const tipos = new Set();
    await new Promise((resolve) => {
      const limite = setTimeout(resolve, 8000);
      pc.onicecandidate = (ev) => {
        if (ev.candidate) {
          const m = / typ (\w+)/.exec(ev.candidate.candidate || "");
          if (m) tipos.add(m[1]);
        } else { clearTimeout(limite); resolve(); }
      };
      pc.onicecandidateerror = (ev) =>
        registrarDiagnostico("Error ICE " + (ev.errorCode || "") +
          " " + (ev.url || ""));
      pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(resolve);
    });
    pc.close();
    registrarDiagnostico("Candidatos: " +
      ([...tipos].join(", ") || "ninguno") +
      (tipos.has("relay") ? " · TURN funciona ✓"
        : " · sin relay: en redes estrictas puede no conectar"));
  } catch (e) {
    registrarDiagnostico("Prueba ICE falló: " + e.message);
  } finally { restaurar(); }
}

// ───────────────────────── Arranque ─────────────────────────

function iniciar() {
  $("tab-login").addEventListener("click", () => ponerModoAuth("login"));
  $("tab-registro").addEventListener("click", () => ponerModoAuth("registro"));
  $("form-auth").addEventListener("submit", enviarAuth);
  $("btn-comprobar-estado").addEventListener("click", comprobarEstado);
  $("btn-salir-espera").addEventListener("click", cerrarSesion);
  $("btn-salir").addEventListener("click", cerrarSesion);
  $("btn-buscar-actualizacion").addEventListener("click", () => buscarActualizacion(true));
  document.querySelectorAll(".nav-btn").forEach((b) =>
    b.addEventListener("click", () => cambiarSeccion(b.dataset.seccion)));
  $("form-crear-grupo").addEventListener("submit", crearGrupo);
  $("form-unirse-grupo").addEventListener("submit", unirseGrupo);
  $("form-buscar-amigo").addEventListener("submit", buscarAmigo);
  $("input-foto-perfil").addEventListener("change", cambiarFotoPerfil);
  $("btn-quitar-foto").addEventListener("click", quitarFotoPerfil);
  $("btn-copiar-id").addEventListener("click", () =>
    copiarTexto(estado.usuario.codigo_publico, "Tu ID"));
  $("btn-generar-invitacion").addEventListener("click", generarInvitacion);
  $("btn-volver").addEventListener("click", volverAChats);
  $("btn-copiar-codigo-sala").addEventListener("click", () => {
    const conv = estado.conversacion;
    if (conv && conv.modo === "sala") copiarTexto(conv.sala.codigo, "Código del grupo");
  });
  $("btn-llamar-dm").addEventListener("click", () => {
    const conv = estado.conversacion;
    if (conv && conv.modo === "dm") iniciarLlamada(conv.amigo, null);
  });
  document.querySelectorAll(".pestana").forEach((b) =>
    b.addEventListener("click", () => cambiarPanel(b.dataset.panel)));
  $("form-mensaje").addEventListener("submit", enviarTexto);
  for (const id of ["input-foto", "input-video", "input-camara", "input-documento"]) {
    $(id).addEventListener("change", subirArchivo);
  }
  const alternarMenu = (btnId, menuId) => {
    const menu = $(menuId);
    const abrir = menu.hidden;
    $("menu-anexar").hidden = true;
    $("menu-efimeros").hidden = true;
    menu.hidden = !abrir;
    $(btnId).setAttribute("aria-expanded", String(abrir));
  };
  $("btn-anexar").addEventListener("click", () => alternarMenu("btn-anexar", "menu-anexar"));
  $("btn-efimeros").addEventListener("click", () => alternarMenu("btn-efimeros", "menu-efimeros"));
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".envoltura-anexar, .fila-efimeros")) {
      $("menu-anexar").hidden = true;
      $("menu-efimeros").hidden = true;
    }
  });
  document.querySelectorAll("#menu-anexar [data-anexo]").forEach((b) =>
    b.addEventListener("click", () => {
      $("menu-anexar").hidden = true;
      const tipo = b.dataset.anexo;
      if (tipo === "ubicacion") compartirUbicacion();
      else $("input-" + tipo).click();
    }));
  document.querySelectorAll("#menu-efimeros [data-segundos]").forEach((b) =>
    b.addEventListener("click", () => {
      estado.efimeroSegundos = Number(b.dataset.segundos);
      const clave = claveEfimero();
      if (clave) {
        if (estado.efimeroSegundos) localStorage.setItem(clave, String(estado.efimeroSegundos));
        else localStorage.removeItem(clave);
      }
      $("menu-efimeros").hidden = true;
      pintarEtiquetaEfimero();
      toast(estado.efimeroSegundos
        ? "Los mensajes nuevos se borrarán solos."
        : "Mensajes normales: ya no se borran solos.");
    }));
  $("banner-evento").addEventListener("click", () => cambiarPanel("agenda"));
  $("btn-stickers").addEventListener("click", () => {
    const panel = $("panel-stickers");
    panel.hidden = !panel.hidden;
    if (!panel.hidden) {
      pintarPanelStickers();
      registrarCapa("stickers", () => { panel.hidden = true; });
    } else quitarCapa("stickers");
  });
  $("btn-crear-sticker").addEventListener("click", () =>
    $("input-sticker").click());
  $("input-sticker").addEventListener("change", crearStickerDesdeFoto);
  $("btn-voz").addEventListener("click", iniciarGrabacion);
  $("btn-enviar-voz").addEventListener("click", () => terminarGrabacion(false));
  $("btn-cancelar-voz").addEventListener("click", () => terminarGrabacion(true));
  conectarEditorRecorte();
  $("form-evento").addEventListener("submit", crearEvento);
  $("btn-cerrar-visor").addEventListener("click", cerrarVisor);
  $("btn-aceptar").addEventListener("click", aceptarLlamada);
  $("btn-rechazar").addEventListener("click", rechazarLlamada);
  $("btn-colgar").addEventListener("click", () => terminarLlamada(true));
  $("btn-mute").addEventListener("click", alternarMute);

  // v0.5.0
  aplicarApariencia();
  try { history.replaceState({ base: true }, ""); history.pushState({ base: true }, ""); } catch { /* */ }
  $("btn-info-chat").addEventListener("click", () => cambiarPanel("info"));
  $("descarga-mi-permiso").addEventListener("change", cambiarPermisoDescarga);
  $("btn-descargar-visor").addEventListener("click", descargarDesdeVisor);
  $("btn-cerrar-stickers").addEventListener("click", () => {
    $("panel-stickers").hidden = true; quitarCapa("stickers");
  });
  document.addEventListener("click", (e) => {
    const panel = $("panel-stickers");
    if (!panel.hidden && !e.target.closest("#panel-stickers, #btn-stickers")) {
      panel.hidden = true; quitarCapa("stickers");
    }
  });
  let stickersY = null;
  $("panel-stickers").addEventListener("touchstart", (e) => {
    stickersY = e.touches[0].clientY;
  }, { passive: true });
  $("panel-stickers").addEventListener("touchend", (e) => {
    if (stickersY != null &&
        e.changedTouches[0].clientY - stickersY > 70) {
      $("panel-stickers").hidden = true; quitarCapa("stickers");
    }
    stickersY = null;
  }, { passive: true });
  const alternarEnviarVoz = () => {
    const hayTexto = $("input-texto").value.trim().length > 0;
    $("btn-enviar").hidden = !hayTexto;
    $("btn-voz").hidden = hayTexto;
  };
  $("input-texto").addEventListener("input", alternarEnviarVoz);
  alternarEnviarVoz();
  $("btn-cancelar-previa").addEventListener("click", cerrarPreviaArchivo);
  $("btn-enviar-previa").addEventListener("click", enviarPreviaArchivo);
  $("btn-previa-rotar").addEventListener("click", () => {
    previa.rotacion = (previa.rotacion + 90) % 360;
    const img = $("previa-media").querySelector("img");
    if (img) img.style.transform = "rotate(" + previa.rotacion + "deg)";
  });
  $("btn-previa-cuadrado").addEventListener("click", (e) => {
    previa.cuadrado = !previa.cuadrado;
    e.currentTarget.setAttribute("aria-pressed", String(previa.cuadrado));
    e.currentTarget.classList.toggle("primario", previa.cuadrado);
  });
  $("btn-cerrar-contacto").addEventListener("click", () =>
    cerrarCapa("perfil-contacto"));
  $("btn-contacto-llamar").addEventListener("click", () => {
    cerrarCapa("perfil-contacto");
    if (contactoActual) iniciarLlamada(contactoActual, null);
  });
  $("btn-contacto-multimedia").addEventListener("click", () => {
    cerrarCapa("perfil-contacto");
    cambiarPanel("info");
  });
  $("input-fondo-chat").addEventListener("change", ponerFondoFoto);
  $("btn-quitar-fondo").addEventListener("click", () => {
    const ap = leerApariencia(); delete ap.fondoFoto;
    guardarApariencia(ap); aplicarApariencia();
  });
  $("apariencia-transparencia").addEventListener("input", (e) => {
    const ap = leerApariencia();
    ap.transparencia = Number(e.target.value);
    guardarApariencia(ap); aplicarApariencia();
  });
  $("apariencia-difuminado").addEventListener("input", (e) => {
    const ap = leerApariencia();
    ap.difuminado = Number(e.target.value);
    guardarApariencia(ap); aplicarApariencia();
  });
  $("btn-probar-ice").addEventListener("click", probarIce);

  window.addEventListener("online", () => {
    pintarConexion();
    if (estado.token) { conectarWS(); procesarColaEnvio(); }
  });
  window.addEventListener("offline", () => pintarConexion());

  if (estado.token && estado.usuario) {
    entrarApp(); // sesión guardada: entra directo, también sin internet
  } else {
    mostrarVista("auth");
  }
  // Splash breve: se desvanece en cuanto la primera vista está lista.
  setTimeout(() => {
    const splash = $("splash");
    if (!splash) return;
    splash.classList.add("oculto");
    setTimeout(() => splash.remove(), 500);
  }, 650);
}

document.addEventListener("DOMContentLoaded", iniciar);
