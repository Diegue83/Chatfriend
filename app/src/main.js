"use strict";
/*
 * Mensajería — frontend vanilla (sin frameworks ni build step).
 *
 * Habla directo con el servidor:
 *   REST  POST /api/registro | /api/login          {nombre, clave}
 *         POST /api/salas {nombre} · POST /api/salas/unirse {codigo}
 *         GET  /api/salas
 *         GET  /api/salas/{id}/mensajes
 *         POST /api/salas/{id}/archivos  (multipart, campo "archivo")
 *         GET|POST /api/salas/{id}/eventos · DELETE /api/eventos/{id}
 *   WS    ws(s)://<servidor>/ws?token=<token>
 *         → {tipo:"mensaje"|"senal"|"entrar_sala", ...}
 *         ← {tipo:"mensaje"|"senal"|"presencia"|"evento"|"recordatorio", ...}
 *
 * La única parte nativa es el puente de llamada en segundo plano
 * (start_call_service / stop_call_service en src-tauri/src/lib.rs).
 */

// ───────────────────────── Estado ─────────────────────────

const LS = { servidor: "mensajeria.servidor", token: "mensajeria.token", usuario: "mensajeria.usuario" };

const estado = {
  servidor: localStorage.getItem(LS.servidor) || "http://localhost:8080",
  token: localStorage.getItem(LS.token) || null,
  usuario: JSON.parse(localStorage.getItem(LS.usuario) || "null"), // {id, nombre}
  salas: [],
  salaActual: null,        // {id, nombre, codigo}
  mensajesVistos: new Set(), // ids ya pintados (dedupe REST vs WS vs subida)
  eventos: [],
  presencia: [],           // [{id, nombre}] de la sala actual
  ws: null,
  wsReintentoMs: 1000,
  wsCierreManual: false,
  modoAuth: "login",       // "login" | "registro"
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
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), 6000);
}

function mostrarError(id, mensaje) {
  const nodo = $(id);
  nodo.textContent = mensaje || "";
  nodo.hidden = !mensaje;
}

function guardarSesion() {
  localStorage.setItem(LS.servidor, estado.servidor);
  if (estado.token) localStorage.setItem(LS.token, estado.token);
  else localStorage.removeItem(LS.token);
  if (estado.usuario) localStorage.setItem(LS.usuario, JSON.stringify(estado.usuario));
  else localStorage.removeItem(LS.usuario);
}

/** Normaliza lo tecleado en el campo Servidor: añade esquema y quita "/" final. */
function normalizarServidor(valor) {
  let s = (valor || "").trim().replace(/\/+$/, "");
  if (s && !/^https?:\/\//i.test(s)) s = "http://" + s;
  return s || "http://localhost:8080";
}

/** URL absoluta para un archivo_url relativo tipo "/archivos/xxx". */
function urlArchivo(archivoUrl) {
  if (!archivoUrl) return "";
  if (/^https?:\/\//i.test(archivoUrl)) return archivoUrl;
  return estado.servidor + (archivoUrl.startsWith("/") ? archivoUrl : "/" + archivoUrl);
}

function formatearHora(iso) {
  const f = new Date(iso);
  if (isNaN(f)) return "";
  const hoy = new Date();
  const mismoDia = f.toDateString() === hoy.toDateString();
  const hora = f.toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit" });
  return mismoDia ? hora : f.toLocaleDateString("es-MX", { day: "numeric", month: "short" }) + " " + hora;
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
    throw new Error("No se pudo conectar con el servidor (" + estado.servidor + ").");
  }
  if (resp.status === 401 && estado.token) {
    cerrarSesion();
    throw new Error("Tu sesión expiró. Inicia sesión de nuevo.");
  }
  const datos = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new Error((datos && (datos.error || datos.mensaje)) || ("Error " + resp.status));
  }
  return datos;
}

// ───────────────────────── Vistas ─────────────────────────

function mostrarVista(nombre) {
  for (const v of ["auth", "salas", "sala"]) $("vista-" + v).hidden = v !== nombre;
}

// ───────────────────────── Auth ─────────────────────────

function ponerModoAuth(modo) {
  estado.modoAuth = modo;
  $("tab-login").classList.toggle("activo", modo === "login");
  $("tab-registro").classList.toggle("activo", modo === "registro");
  $("auth-boton").textContent = modo === "login" ? "Entrar" : "Crear cuenta";
  $("auth-clave").autocomplete = modo === "login" ? "current-password" : "new-password";
  mostrarError("auth-error", "");
}

async function enviarAuth(evento) {
  evento.preventDefault();
  estado.servidor = normalizarServidor($("auth-servidor").value);
  $("auth-servidor").value = estado.servidor;
  const nombre = $("auth-nombre").value.trim();
  const clave = $("auth-clave").value;
  const boton = $("auth-boton");
  boton.disabled = true;
  mostrarError("auth-error", "");
  try {
    const ruta = estado.modoAuth === "login" ? "/api/login" : "/api/registro";
    const datos = await api(ruta, { method: "POST", body: { nombre, clave } });
    estado.token = datos.token;
    estado.usuario = datos.usuario;
    guardarSesion();
    await entrarApp();
  } catch (e) {
    mostrarError("auth-error", e.message);
  } finally {
    boton.disabled = false;
  }
}

function cerrarSesion() {
  estado.token = null;
  estado.usuario = null;
  estado.salaActual = null;
  guardarSesion();
  desconectarWS();
  mostrarVista("auth");
}

async function entrarApp() {
  $("salas-usuario").textContent = estado.usuario
    ? estado.usuario.nombre + " · " + estado.servidor.replace(/^https?:\/\//, "")
    : "";
  mostrarVista("salas");
  conectarWS();
  await cargarSalas();
  // Permiso para avisar recordatorios aunque la pestaña no esté al frente.
  if ("Notification" in window && Notification.permission === "default") {
    Notification.requestPermission().catch(() => {});
  }
}

// ───────────────────────── Salas ─────────────────────────

async function cargarSalas() {
  try {
    estado.salas = await api("/api/salas");
    mostrarError("salas-error", "");
  } catch (e) {
    estado.salas = [];
    mostrarError("salas-error", e.message);
  }
  pintarSalas();
}

function pintarSalas() {
  const lista = $("lista-salas");
  lista.replaceChildren();
  $("salas-vacio").hidden = estado.salas.length > 0;
  for (const sala of estado.salas) {
    const li = el("li");
    li.appendChild(el("div", "sala-avatar", (sala.nombre || "?").trim().charAt(0).toUpperCase()));
    const info = el("div", "sala-info");
    info.appendChild(el("div", "nombre", sala.nombre));
    info.appendChild(el("div", "mini", "Código: " + sala.codigo));
    li.appendChild(info);
    li.appendChild(el("span", "mini", "›"));
    li.addEventListener("click", () => abrirSala(sala));
    lista.appendChild(li);
  }
}

async function crearSala(evento) {
  evento.preventDefault();
  const nombre = $("crear-sala-nombre").value.trim();
  if (!nombre) return;
  try {
    const sala = await api("/api/salas", { method: "POST", body: { nombre } });
    $("crear-sala-nombre").value = "";
    $("sala-creada-codigo").textContent = sala.codigo;
    $("sala-creada").hidden = false;
    $("btn-copiar-codigo").onclick = () => copiarTexto(sala.codigo);
    if (!estado.salas.some((s) => s.id === sala.id)) estado.salas.push(sala);
    pintarSalas();
    toast("Sala «" + sala.nombre + "» creada. Comparte el código " + sala.codigo);
  } catch (e) {
    mostrarError("salas-error", e.message);
  }
}

async function unirseSala(evento) {
  evento.preventDefault();
  const codigo = $("unirse-codigo").value.trim();
  if (!codigo) return;
  try {
    const sala = await api("/api/salas/unirse", { method: "POST", body: { codigo } });
    $("unirse-codigo").value = "";
    if (sala && sala.id && !estado.salas.some((s) => s.id === sala.id)) estado.salas.push(sala);
    await cargarSalas();
    const destino = estado.salas.find((s) => s.codigo === codigo) || sala;
    if (destino && destino.id) abrirSala(destino);
  } catch (e) {
    mostrarError("salas-error", e.message);
  }
}

async function copiarTexto(texto) {
  try {
    await navigator.clipboard.writeText(texto);
    toast("Código copiado: " + texto);
  } catch {
    toast("Código de invitación: " + texto); // sin portapapeles: al menos se ve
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
    $("estado-conexion").classList.add("ok");
    if (estado.salaActual) enviarWS({ tipo: "entrar_sala", sala_id: estado.salaActual.id });
  };
  ws.onmessage = (ev) => {
    let datos;
    try { datos = JSON.parse(ev.data); } catch { return; }
    manejarEventoWS(datos);
  };
  ws.onclose = () => {
    $("estado-conexion").classList.remove("ok");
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
  $("estado-conexion").classList.remove("ok");
}

function enviarWS(objeto) {
  if (estado.ws && estado.ws.readyState === WebSocket.OPEN) {
    estado.ws.send(JSON.stringify(objeto));
    return true;
  }
  return false;
}

function manejarEventoWS(datos) {
  switch (datos.tipo) {
    case "mensaje":
      if (estado.salaActual && datos.mensaje && datos.mensaje.sala_id === estado.salaActual.id) {
        pintarMensaje(datos.mensaje, true);
      }
      break;
    case "presencia":
      if (estado.salaActual && datos.sala_id === estado.salaActual.id) {
        estado.presencia = datos.usuarios || [];
        pintarPresencia();
      }
      break;
    case "senal":
      manejarSenal(datos);
      break;
    case "evento":
      if (estado.salaActual && datos.evento && datos.evento.sala_id === estado.salaActual.id) {
        cargarEventos();
      }
      break;
    case "recordatorio":
      avisarRecordatorio(datos.evento);
      break;
  }
}

// ───────────────────────── Sala: abrir y pestañas ─────────────────────────

async function abrirSala(sala) {
  estado.salaActual = sala;
  estado.mensajesVistos = new Set();
  estado.presencia = [];
  $("sala-nombre").textContent = sala.nombre;
  $("sala-meta").textContent = "Código: " + sala.codigo;
  $("mensajes").replaceChildren();
  mostrarVista("sala");
  cambiarPanel("chat");
  pintarPresencia();
  enviarWS({ tipo: "entrar_sala", sala_id: sala.id });
  await Promise.all([cargarMensajes(), cargarEventos()]);
  $("input-texto").focus();
}

function cambiarPanel(panel) {
  for (const p of ["chat", "agenda", "llamadas"]) $("panel-" + p).hidden = p !== panel;
  document.querySelectorAll(".pestana").forEach((b) =>
    b.classList.toggle("activa", b.dataset.panel === panel));
  if (panel === "chat") bajarChat(false);
}

// ───────────────────────── Chat ─────────────────────────

async function cargarMensajes() {
  if (!estado.salaActual) return;
  try {
    const mensajes = await api("/api/salas/" + estado.salaActual.id + "/mensajes");
    for (const m of mensajes) pintarMensaje(m, false);
    bajarChat(false);
  } catch (e) {
    toast(e.message);
  }
}

function pintarMensaje(mensaje, enVivo) {
  if (!mensaje || mensaje.id == null || estado.mensajesVistos.has(mensaje.id)) return;
  estado.mensajesVistos.add(mensaje.id);

  const contenedor = $("mensajes");
  const cercaDelFondo = contenedor.scrollHeight - contenedor.scrollTop - contenedor.clientHeight < 160;
  const propio = estado.usuario && mensaje.autor_id === estado.usuario.id;

  const burbuja = el("div", "mensaje" + (propio ? " propio" : ""));
  if (!propio) burbuja.appendChild(el("div", "autor", mensaje.autor_nombre || "Alguien"));

  if (mensaje.archivo_url) {
    const url = urlArchivo(mensaje.archivo_url);
    if (mensaje.archivo_tipo === "video") {
      const video = document.createElement("video");
      video.src = url;
      video.controls = true;
      video.preload = "metadata";
      video.playsInline = true;
      burbuja.appendChild(video);
    } else {
      const img = document.createElement("img");
      img.src = url;
      img.alt = "Foto compartida";
      img.loading = "lazy";
      burbuja.appendChild(img);
    }
    const enlace = el("a", "descargar", "⬇ Abrir / descargar");
    enlace.href = url;
    enlace.target = "_blank";
    enlace.rel = "noopener";
    enlace.download = "";
    burbuja.appendChild(enlace);
  }

  if (mensaje.texto) burbuja.appendChild(el("div", "texto", mensaje.texto));
  burbuja.appendChild(el("div", "hora", formatearHora(mensaje.creado_en)));
  contenedor.appendChild(burbuja);

  if (!enVivo || propio || cercaDelFondo) bajarChat(enVivo);
}

function bajarChat(suave) {
  const contenedor = $("mensajes");
  contenedor.scrollTo({ top: contenedor.scrollHeight, behavior: suave ? "smooth" : "auto" });
}

function enviarTexto(evento) {
  evento.preventDefault();
  const input = $("input-texto");
  const texto = input.value.trim();
  if (!texto || !estado.salaActual) return;
  const ok = enviarWS({ tipo: "mensaje", sala_id: estado.salaActual.id, texto });
  if (!ok) {
    toast("Sin conexión: el mensaje no se envió. Reintentando conectar…");
    conectarWS();
    return;
  }
  input.value = "";
  // El servidor devuelve el mensaje por WS (también al autor) y ahí se pinta.
}

async function subirArchivo(evento) {
  const input = evento.target;
  const archivo = input.files && input.files[0];
  input.value = ""; // permite volver a elegir el mismo archivo
  if (!archivo || !estado.salaActual) return;
  if (!/^(image|video)\//.test(archivo.type)) {
    toast("Solo se pueden adjuntar fotos o videos.");
    return;
  }
  const formData = new FormData();
  formData.append("archivo", archivo);
  $("subiendo").hidden = false;
  try {
    const mensaje = await api("/api/salas/" + estado.salaActual.id + "/archivos", {
      method: "POST",
      body: formData,
    });
    // La respuesta ya es el mensaje creado; si el WS también lo difunde,
    // el dedupe por id evita pintarlo dos veces.
    pintarMensaje(mensaje, true);
  } catch (e) {
    toast("No se pudo subir: " + e.message);
  } finally {
    $("subiendo").hidden = true;
  }
}

// ───────────────────────── Agenda ─────────────────────────

async function cargarEventos() {
  if (!estado.salaActual) return;
  try {
    estado.eventos = await api("/api/salas/" + estado.salaActual.id + "/eventos");
  } catch (e) {
    estado.eventos = [];
    toast(e.message);
  }
  pintarEventos();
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

function pintarEventos() {
  const lista = $("lista-eventos");
  lista.replaceChildren();
  const ordenados = [...estado.eventos].sort(
    (a, b) => new Date(a.fecha_hora) - new Date(b.fecha_hora));
  $("eventos-vacio").hidden = ordenados.length > 0;
  const ahora = new Date();
  for (const evento of ordenados) {
    const li = el("li", new Date(evento.fecha_hora) < ahora ? "pasado" : "");
    const info = el("div", "evento-info");
    info.appendChild(el("div", "titulo", evento.titulo));
    info.appendChild(el("div", "cuando", cuandoEs(evento.fecha_hora)));
    if (evento.descripcion) info.appendChild(el("div", "descripcion", evento.descripcion));
    li.appendChild(info);
    // Botón borrar solo en eventos propios. El campo de autor puede venir
    // como creador_id o autor_id según el servidor; si no viene ninguno se
    // muestra igual y el servidor decide (403 si no es tuyo).
    const dueno = evento.creado_por != null ? evento.creado_por
      : (evento.creador_id != null ? evento.creador_id : evento.autor_id);
    if (dueno == null || (estado.usuario && dueno === estado.usuario.id)) {
      const btn = el("button", "btn fantasma", "🗑");
      btn.type = "button";
      btn.title = "Borrar evento";
      btn.addEventListener("click", () => borrarEvento(evento));
      li.appendChild(btn);
    }
    lista.appendChild(li);
  }
}

async function crearEvento(evento) {
  evento.preventDefault();
  if (!estado.salaActual) return;
  const titulo = $("evento-titulo").value.trim();
  const descripcion = $("evento-descripcion").value.trim();
  const fechaLocal = $("evento-fecha").value; // "YYYY-MM-DDTHH:mm" local
  if (!titulo || !fechaLocal) return;
  try {
    await api("/api/salas/" + estado.salaActual.id + "/eventos", {
      method: "POST",
      body: { titulo, descripcion, fecha_hora: new Date(fechaLocal).toISOString() },
    });
    $("form-evento").reset();
    await cargarEventos(); // el WS {tipo:"evento"} también refresca a los demás
    toast("Evento agendado: " + titulo);
  } catch (e) {
    toast(e.message);
  }
}

async function borrarEvento(evento) {
  if (!confirm("¿Borrar el evento «" + evento.titulo + "»?")) return;
  try {
    await api("/api/eventos/" + evento.id, { method: "DELETE" });
    estado.eventos = estado.eventos.filter((e) => e.id !== evento.id);
    pintarEventos();
  } catch (e) {
    toast(e.message);
  }
}

function avisarRecordatorio(evento) {
  const titulo = evento && evento.titulo ? evento.titulo : "Evento";
  const cuando = evento && evento.fecha_hora ? cuandoEs(evento.fecha_hora) : "";
  toast("🔔 Recordatorio: " + titulo + (cuando ? " (" + cuando + ")" : ""), "recordatorio");
  if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
  if ("Notification" in window && Notification.permission === "granted") {
    new Notification("🔔 " + titulo, { body: cuando || "Recordatorio de tu sala" });
  }
  if (estado.salaActual && evento && evento.sala_id === estado.salaActual.id) cargarEventos();
}

// ───────────────────────── Presencia ─────────────────────────

function pintarPresencia() {
  const otros = estado.presencia.filter((u) => !estado.usuario || u.id !== estado.usuario.id);
  const insignia = $("presencia-cuenta");
  insignia.textContent = String(otros.length);
  insignia.hidden = otros.length === 0;

  const lista = $("lista-presencia");
  lista.replaceChildren();
  $("presencia-vacio").hidden = otros.length > 0;
  for (const usuario of otros) {
    const li = el("li");
    li.appendChild(el("span", "presencia-punto"));
    const info = el("div", "sala-info");
    info.appendChild(el("div", "nombre", usuario.nombre));
    info.appendChild(el("div", "mini", "En línea"));
    li.appendChild(info);
    const btn = el("button", "btn primario", "📞 Llamar");
    btn.type = "button";
    btn.disabled = llamada.estado !== "libre";
    btn.addEventListener("click", () => iniciarLlamada(usuario));
    li.appendChild(btn);
    lista.appendChild(li);
  }
}

// ───────────────────────── Llamada de audio WebRTC 1 a 1 ─────────────────────────
//
// Señalización por el mismo WebSocket: {tipo:"senal", sala_id, para, datos}
// con datos = {clase: "invitacion"|"aceptar"|"rechazar"|"colgar"|
//              "offer"|"answer"|"ice", sdp?, candidate?}.
//
// Flujo: quien llama manda "invitacion" → el otro acepta ("aceptar") →
// quien llamó crea la oferta SDP ("offer") → el otro responde ("answer") →
// ambos intercambian candidatos ICE ("ice") hasta conectar el audio.
//
// STUN público de Google: basta para descubrir la IP pública en la mayoría
// de redes domésticas. OJO: entre redes distintas con NAT simétrico / CGNAT
// (muy común en datos móviles) la llamada NO conectará solo con STUN: para
// producción hace falta un servidor TURN propio (p. ej. coturn) con
// credenciales, añadido a iceServers. Queda fuera de este prototipo.

const CONFIG_RTC = {
  iceServers: [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    // TODO(producción): { urls: "turn:tu-servidor:3478", username, credential }
  ],
};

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
  inicio: null,
  intervaloDuracion: null,
};

function enviarSenal(para, datos) {
  enviarWS({ tipo: "senal", sala_id: llamada.salaId, para, datos });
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
  return navigator.mediaDevices.getUserMedia({ audio: true });
}

function crearPeerConnection() {
  const pc = new RTCPeerConnection(CONFIG_RTC);
  for (const pista of llamada.streamLocal.getAudioTracks()) {
    pc.addTrack(pista, llamada.streamLocal);
  }
  pc.ontrack = (ev) => {
    const audio = $("audio-remoto");
    audio.srcObject = ev.streams[0];
    audio.play().catch(() => {}); // autoplay: el gesto de aceptar/llamar lo permite
  };
  pc.onicecandidate = (ev) => {
    if (ev.candidate) {
      enviarSenal(llamada.parId, { clase: "ice", candidate: ev.candidate.toJSON() });
    }
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === "connected") llamadaConectada();
    if (["failed", "disconnected", "closed"].includes(pc.connectionState) &&
        llamada.estado === "en-curso") {
      toast("La llamada se cortó (" + pc.connectionState + ").");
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

// ── Saliente ──

async function iniciarLlamada(usuario) {
  if (llamada.estado !== "libre" || !estado.salaActual) return;
  try {
    llamada.streamLocal = await obtenerMicrofono();
  } catch {
    toast("No se pudo acceder al micrófono. Revisa el permiso.");
    return;
  }
  llamada.estado = "llamando";
  llamada.parId = usuario.id;
  llamada.parNombre = usuario.nombre;
  llamada.salaId = estado.salaActual.id;
  mostrarPantallaLlamada("Llamando…");
  enviarSenal(usuario.id, { clase: "invitacion" });
  llamada.temporizador = setTimeout(() => {
    toast(llamada.parNombre + " no contestó.");
    terminarLlamada(true);
  }, 45000);
  pintarPresencia();
}

// ── Entrante ──

function llamadaEntrante(de, deNombre, salaId) {
  if (llamada.estado !== "libre") {
    // Ocupado: rechazar automáticamente sin interrumpir la llamada actual.
    enviarWS({ tipo: "senal", sala_id: salaId, para: de, datos: { clase: "rechazar" } });
    return;
  }
  llamada.estado = "entrante";
  llamada.parId = de;
  llamada.parNombre = deNombre || "Alguien";
  llamada.salaId = salaId;
  $("entrante-nombre").textContent = llamada.parNombre;
  $("modal-entrante").hidden = false;
  if (navigator.vibrate) navigator.vibrate([300, 150, 300]);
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
  llamada.estado = "en-curso";
  mostrarPantallaLlamada("Conectando…");
  puenteServicioLlamada(true);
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
      try {
        const pc = crearPeerConnection();
        const oferta = await pc.createOffer();
        await pc.setLocalDescription(oferta);
        enviarSenal(de, { clase: "offer", sdp: pc.localDescription.toJSON() });
      } catch {
        toast("No se pudo iniciar la llamada.");
        terminarLlamada(true);
      }
      break;

    case "offer": // aceptamos antes; respondemos con answer
      if (llamada.estado !== "en-curso" || de !== llamada.parId) return;
      try {
        const pc = crearPeerConnection();
        await pc.setRemoteDescription(datos.sdp);
        await aplicarCandidatosPendientes();
        const respuesta = await pc.createAnswer();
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

function mostrarPantallaLlamada(textoEstado) {
  $("llamada-nombre").textContent = llamada.parNombre;
  $("llamada-estado").textContent = textoEstado;
  llamada.silenciado = false;
  $("btn-mute").textContent = "Silenciar";
  $("pantalla-llamada").hidden = false;
}

function llamadaConectada() {
  if (llamada.inicio) return;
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
    temporizador: null, inicio: null, intervaloDuracion: null,
  });
  pintarPresencia();
}

// ───────────────────────── Arranque ─────────────────────────

function iniciar() {
  $("auth-servidor").value = estado.servidor;
  $("tab-login").addEventListener("click", () => ponerModoAuth("login"));
  $("tab-registro").addEventListener("click", () => ponerModoAuth("registro"));
  $("form-auth").addEventListener("submit", enviarAuth);
  $("btn-salir").addEventListener("click", cerrarSesion);
  $("form-crear-sala").addEventListener("submit", crearSala);
  $("form-unirse").addEventListener("submit", unirseSala);
  $("btn-volver").addEventListener("click", () => {
    estado.salaActual = null;
    mostrarVista("salas");
    cargarSalas();
  });
  $("btn-copiar-codigo-sala").addEventListener("click", () => {
    if (estado.salaActual) copiarTexto(estado.salaActual.codigo);
  });
  document.querySelectorAll(".pestana").forEach((b) =>
    b.addEventListener("click", () => cambiarPanel(b.dataset.panel)));
  $("form-mensaje").addEventListener("submit", enviarTexto);
  $("input-archivo").addEventListener("change", subirArchivo);
  $("form-evento").addEventListener("submit", crearEvento);
  $("btn-aceptar").addEventListener("click", aceptarLlamada);
  $("btn-rechazar").addEventListener("click", rechazarLlamada);
  $("btn-colgar").addEventListener("click", () => terminarLlamada(true));
  $("btn-mute").addEventListener("click", alternarMute);

  if (estado.token && estado.usuario) {
    entrarApp(); // sesión guardada; si el token ya no vale, api() cierra sesión
  } else {
    mostrarVista("auth");
  }
}

document.addEventListener("DOMContentLoaded", iniciar);
