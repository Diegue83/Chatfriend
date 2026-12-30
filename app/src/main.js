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
 * archivo {tipo:"archivo", mime, nombre, claveArchivoB64, ivArchivoB64};
 * evento {titulo, descripcion}.
 * Contextos AAD: "sala:{id}", "dm:{min}:{max}",
 * "evento:sala:{id}", "evento:dm:{min}:{max}".
 *
 * La única parte nativa es el puente de llamada en segundo plano
 * (start_call_service / stop_call_service en src-tauri/src/lib.rs).
 */

// ───────────────────────── Estado ─────────────────────────

// Servidor por defecto: la app ya viene apuntando aquí y el primer uso
// no exige escribir nada. El campo Servidor sigue editable por si Diego
// cambia de servidor; lo tecleado se guarda en localStorage.
const SERVIDOR_POR_DEFECTO = "https://chatfriend-vkob.onrender.com";

// Link de descarga que se comparte junto al código de invitación.
// NOTA: el repo Diegue83/Chatfriend es PRIVADO, así que este link solo
// funcionará para invitados si Diego publica el APK en un lugar
// accesible (release público, Drive, etc.) y pone aquí esa URL.
const URL_DESCARGA = "https://github.com/Diegue83/Chatfriend/releases/latest";

const LS = {
  servidor: "mensajeria.servidor",
  token: "mensajeria.token",
  usuario: "mensajeria.usuario",
};

const estado = {
  // Migración: quien guardó el viejo defecto localhost pasa al servidor
  // real; cualquier otro servidor tecleado se respeta.
  servidor: (() => {
    const guardado = localStorage.getItem(LS.servidor);
    return !guardado || guardado === "http://localhost:8080"
      ? SERVIDOR_POR_DEFECTO
      : guardado;
  })(),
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
  return s || SERVIDOR_POR_DEFECTO;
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
    const e = new Error("No se pudo conectar con el servidor (" + estado.servidor + ").");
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
async function bajarArchivoCifrado(archivoId) {
  let resp;
  try {
    resp = await fetch(estado.servidor + "/api/archivos/" + archivoId, {
      headers: { Authorization: "Bearer " + estado.token },
    });
  } catch {
    throw new Error("No se pudo conectar con el servidor.");
  }
  if (!resp.ok) throw new Error("No se pudo bajar el archivo (error " + resp.status + ").");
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
  estado.servidor = normalizarServidor($("auth-servidor").value);
  $("auth-servidor").value = estado.servidor;
  const nombre = $("auth-nombre").value.trim();
  const clave = $("auth-clave").value;
  const botonEnviar = $("auth-boton");
  botonEnviar.disabled = true;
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
    botonEnviar.disabled = false;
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
  for (const id of [...cacheFotos.keys()]) invalidarFotoPerfil(id);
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
  if (estado.token) {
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
      toast(e.message); // sin red: seguimos con la sesión guardada
    }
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
    mostrarVista("auth");
    mostrarError("auth-error", e.message);
    return;
  }

  cargarRegistroClaves();
  $("principal-usuario").textContent =
    estado.usuario.nombre + " · " + estado.usuario.codigo_publico +
    " · " + estado.servidor.replace(/^https?:\/\//, "");
  $("nav-admin").hidden = !estado.usuario.es_admin;
  mostrarVista("principal");
  conectarWS();
  cambiarSeccion("chats");
  cargarAmigos(); // insignia de solicitudes + huellas
  if ("Notification" in window && Notification.permission === "default") {
    Notification.requestPermission().catch(() => {});
  }
}

/** Asegura identidad ECDH local y registra la clave pública si hace falta. */
async function prepararCripto() {
  const identidad = await Cripto.asegurarIdentidad(estado.servidor, estado.usuario.id);
  estado.miClavePublica = identidad.clavePublicaJwkString;
  estado.miHuella = identidad.huella;

  const registrada = estado.usuario.clave_publica;
  if (!mismaClave(registrada, estado.miClavePublica)) {
    estado.usuario = await api("/api/clave-publica", {
      method: "POST",
      body: { clave_publica: estado.miClavePublica },
    });
    guardarSesion();
    if (registrada && identidad.esNueva) {
      toast("🔒 Se creó una clave de cifrado nueva en este dispositivo. " +
        "Los mensajes anteriores no se podrán descifrar aquí.");
    } else if (registrada) {
      toast("🔒 La clave registrada era de otro dispositivo y se reemplazó " +
        "por la de este. Los mensajes cifrados para la otra clave no se " +
        "podrán leer aquí.");
    }
  }
}

async function comprobarEstado() {
  const botonComprobar = $("btn-comprobar-estado");
  botonComprobar.disabled = true;
  mostrarError("espera-error", "");
  try {
    estado.usuario = await api("/api/yo");
    guardarSesion();
    if (estado.usuario.estado === "aprobado") {
      toast("¡Tu cuenta fue aprobada! 🎉");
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
    botonComprobar.disabled = false;
  }
}

// ───────────────────────── Perfil ─────────────────────────

function pintarPerfil() {
  if (!estado.usuario) return;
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
    avatar.textContent = "🙂";
  }
  $("btn-quitar-foto").hidden = !estado.usuario.tiene_foto;
  $("perfil-nombre").textContent = estado.usuario.nombre;
  $("perfil-id").textContent = estado.usuario.codigo_publico || "—";
  $("perfil-huella").textContent = estado.miHuella || "—";
  $("perfil-estado").textContent =
    "Estado: " + estado.usuario.estado +
    (estado.usuario.es_admin ? " · Administrador 🛡️" : "") +
    " · Servidor: " + estado.servidor.replace(/^https?:\/\//, "");
}

/**
 * Reduce la imagen elegida a un JPEG cuadrado de máx. 512px (recorte
 * centrado) y devuelve su base64 sin el prefijo data:. La foto NO va
 * cifrada E2EE: el servidor la guarda y solo la sirve a amigos.
 */
async function procesarFotoPerfil(archivo) {
  const bitmap = await createImageBitmap(archivo).catch(() => null);
  let fuente = bitmap;
  let ancho, alto;
  if (bitmap) {
    ancho = bitmap.width; alto = bitmap.height;
  } else {
    // Respaldo sin createImageBitmap: <img> con object URL.
    const url = URL.createObjectURL(archivo);
    try {
      fuente = await new Promise((resolver, rechazar) => {
        const img = new Image();
        img.onload = () => resolver(img);
        img.onerror = rechazar;
        img.src = url;
      });
      ancho = fuente.naturalWidth; alto = fuente.naturalHeight;
    } finally {
      URL.revokeObjectURL(url);
    }
  }
  const lado = Math.min(ancho, alto);
  const destino = Math.min(512, lado);
  const lienzo = document.createElement("canvas");
  lienzo.width = destino;
  lienzo.height = destino;
  lienzo.getContext("2d").drawImage(
    fuente, (ancho - lado) / 2, (alto - lado) / 2, lado, lado,
    0, 0, destino, destino);
  if (bitmap && bitmap.close) bitmap.close();
  const blob = await new Promise((resolver) =>
    lienzo.toBlob(resolver, "image/jpeg", 0.85));
  if (!blob) throw new Error("No se pudo procesar la imagen.");
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binario = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binario += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binario);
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
  try {
    const fotoBase64 = await procesarFotoPerfil(archivo);
    estado.usuario = await api("/api/foto-perfil", {
      method: "POST",
      body: { foto_base64: fotoBase64 },
    });
    guardarSesion();
    invalidarFotoPerfil(estado.usuario.id);
    pintarPerfil();
    toast("Foto de perfil actualizada. Solo la ven tus amigos. 📷");
  } catch (e) {
    toast("No se pudo subir la foto: " + e.message);
  }
}

async function quitarFotoPerfil() {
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
  }
}

// ───────────────── Chats (DM) y Grupos, pestañas separadas ─────────────────

async function cargarConversaciones() {
  if (!estado.token) return;
  try {
    estado.conversaciones = await api("/api/conversaciones") || [];
    mostrarError("chats-error", "");
  } catch (e) {
    if (e.status !== 401) mostrarError("chats-error", e.message);
  }
  pintarConversaciones();
}

function pintarConversaciones() {
  const ordenadas = [...estado.conversaciones].sort((a, b) =>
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
  try {
    const datos = await api("/api/amigos");
    estado.amigosDatos = {
      amigos: datos.amigos || [],
      recibidas: datos.recibidas || [],
      enviadas: datos.enviadas || [],
    };
    await registrarClavesVistas(estado.amigosDatos.amigos);
    await registrarClavesVistas(estado.amigosDatos.recibidas.map((s) => s.usuario));
  } catch (e) {
    if (e.status !== 401) toast(e.message);
  }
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
  if (opciones.huella) {
    const registro = estado.registroClaves[usuario.id];
    if (!usuario.clave_publica) {
      info.appendChild(el("div", "aviso-clave",
        "⚠ Todavía no tiene clave de cifrado (no ha entrado en la app)."));
    } else if (registro) {
      info.appendChild(el("div", "huella-corta",
        "Huella: " + registro.huellaActual.slice(0, 29) + "… " +
        (registro.verificada ? "✓ verificada" : "(sin verificar)")));
      if (registro.cambioSinVerificar) {
        info.appendChild(el("div", "aviso-clave",
          "⚠ Su clave de cifrado cambió desde la última vez. Puede ser un " +
          "teléfono nuevo… o alguien suplantándolo. Verifica su huella por " +
          "otro canal antes de confiar."));
      }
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
      boton("💬 Chat", "primario pequeno", () => abrirDM(amigo)),
    ];
    const btnLlamar = boton("📞 Llamar", "pequeno", () => iniciarLlamada(amigo, null));
    btnLlamar.disabled = !amigo.en_linea || llamada.estado !== "libre";
    acciones.push(btnLlamar);
    if (amigo.clave_publica && registro && !registro.verificada) {
      acciones.push(boton("✓ Marcar huella verificada", "pequeno", () =>
        marcarHuellaVerificada(amigo.id, amigo.nombre)));
    }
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
    const b = boton("Ya son amigos ✓", "pequeno", () => {});
    b.disabled = true;
    acciones.push(b);
    acciones.push(boton("💬 Chat", "primario pequeno", () => {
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
      ? "Ahora " + usuario.nombre + " y tú son amigos. 🎉"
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
  try {
    estado.usuariosAdmin = await api("/api/admin/usuarios") || [];
    mostrarError("admin-error", "");
  } catch (e) {
    if (e.status !== 401) mostrarError("admin-error", e.message);
  }
  pintarAdmin();
}

function accionesAdmin(usuario) {
  if (estado.usuario && usuario.id === estado.usuario.id) return [];
  const acciones = [];
  const hacer = (accion, texto, clase) => boton(texto, clase + " pequeno", async () => {
    try {
      await api("/api/admin/usuarios/" + usuario.id + "/" + accion, { method: "POST" });
      toast(usuario.nombre + ": " + texto.toLowerCase() + " ✓");
      await cargarAdmin();
    } catch (e) {
      toast(e.message);
    }
  });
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
  }
}

/**
 * Comparte la invitación completa: descarga de la app + código de
 * invitación + servidor. Usa la hoja de compartir del sistema si
 * existe (navigator.share) y si no copia el texto al portapapeles.
 */
async function compartirInvitacion(codigo) {
  const texto =
    "¡Te invito a Chatfriend! 💬\n" +
    "Descarga la app: " + URL_DESCARGA + "\n" +
    "Código de invitación: " + codigo + "\n" +
    "Servidor: " + estado.servidor + "\n" +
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
    toast("Invitación copiada: pégala donde quieras compartirla. 📋");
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
    $("estado-conexion").classList.add("ok");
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
      if (mensajeEsDeConversacionAbierta(mensaje)) {
        pintarMensaje(mensaje, true);
      } else {
        // Otra conversación: reordenar la lista de Chats por actividad y
        // avisar sin contenido (ni texto ni remitente en el toast).
        cargarConversaciones();
        if (estado.usuario && mensaje.autor_id !== estado.usuario.id) {
          toast("💬 Mensaje nuevo");
        }
      }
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

function contextoMensajes() {
  const conv = estado.conversacion;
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

function rutaConversacion(recurso) {
  const conv = estado.conversacion;
  return conv.modo === "sala"
    ? "/api/salas/" + conv.sala.id + "/" + recurso
    : "/api/dm/" + conv.amigo.id + "/" + recurso;
}

function prepararVistaConversacion() {
  estado.mensajesVistos = new Set();
  estado.eventos = [];
  estado.presencia = [];
  $("mensajes").replaceChildren();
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
  $("btn-llamar-dm").hidden = false;
  actualizarBotonLlamarDM();
  prepararVistaConversacion();
  await registrarClaveVista(amigo);
  await Promise.all([cargarMensajes(), cargarEventos()]);
  $("input-texto").focus();
}

function pintarMetaDM() {
  const conv = estado.conversacion;
  if (!conv || conv.modo !== "dm") return;
  $("sala-meta").textContent =
    conv.amigo.en_linea ? "en línea" : "sin conexión";
}

function actualizarBotonLlamarDM() {
  const conv = estado.conversacion;
  const btn = $("btn-llamar-dm");
  if (!conv || conv.modo !== "dm") return;
  // En línea según la lista de amigos más reciente, si la tenemos.
  const fresco = estado.amigosDatos.amigos.find((a) => a.id === conv.amigo.id);
  if (fresco) conv.amigo.en_linea = fresco.en_linea;
  btn.disabled = !conv.amigo.en_linea || llamada.estado !== "libre";
  btn.title = conv.amigo.en_linea ? "Llamar" : "Sin conexión";
  pintarMetaDM();
}

function volverAChats() {
  const eraGrupo = estado.conversacion && estado.conversacion.modo === "sala";
  estado.conversacion = null;
  cerrarVisor();
  mostrarVista("principal");
  // De un grupo se vuelve a Grupos; de un DM, a Chats.
  cambiarSeccion(eraGrupo ? "grupos" : "chats");
}

function cambiarPanel(panel) {
  for (const p of ["chat", "agenda", "llamadas"]) $("panel-" + p).hidden = p !== panel;
  document.querySelectorAll(".pestana").forEach((b) =>
    b.classList.toggle("activa", b.dataset.panel === panel));
  if (panel === "chat") bajarChat(false);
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
async function obtenerDestinatarios() {
  const conv = estado.conversacion;
  let destinatarios;
  if (conv.modo === "sala") {
    destinatarios = await cargarMiembros();
    if (!destinatarios.length) {
      throw new Error("No se pudieron cargar los miembros del grupo.");
    }
  } else {
    // Clave fresca del amigo desde Amigos (pudo cambiar de dispositivo);
    // si ya no aparece como amigo aceptado, no se envía nada.
    await cargarAmigos();
    const fresco = estado.amigosDatos.amigos.find((a) => a.id === conv.amigo.id);
    if (!fresco) {
      throw new Error("Ya no son amigos: no se puede enviar el mensaje.");
    }
    conv.amigo = { ...conv.amigo, ...fresco };
    await registrarClaveVista(conv.amigo);
    pintarMetaDM();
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
  try {
    const mensajes = await api(rutaConversacion("mensajes")) || [];
    for (const m of mensajes) pintarMensaje(m, false);
    await estado.colaPintado;
    bajarChat(false);
  } catch (e) {
    if (e.status !== 401) toast(e.message);
  }
}

/**
 * Descifra mi copia de un mensaje. Prueba las claves conocidas del autor
 * (actual y anteriores). Devuelve el objeto plaintext o null si no se pudo
 * (clave distinta, autor desconocido, copia manipulada…).
 */
async function descifrarMensaje(mensaje) {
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
    if (!propio) {
      const autor = el("div", "autor");
      const conv = estado.conversacion;
      const miembro = conv && conv.modo === "sala"
        ? conv.miembros.find((m) => m.id === mensaje.autor_id)
        : null;
      autor.appendChild(avatarDe(
        mensaje.autor_nombre, mensaje.autor_id, miembro && miembro.tiene_foto));
      autor.appendChild(el("span", null, mensaje.autor_nombre || "Alguien"));
      burbuja.appendChild(autor);
    }

    const plano = await descifrarMensaje(mensaje);
    if (estado.conversacion !== convAlPintar) return;
    if (!plano) {
      burbuja.appendChild(el("div", "texto no-descifrado",
        "🔒 No se pudo descifrar (clave distinta)"));
    } else if (mensaje.tipo === "archivo" || plano.tipo === "archivo") {
      burbuja.appendChild(tarjetaArchivo(mensaje, plano));
    } else {
      burbuja.appendChild(el("div", "texto", plano.texto || ""));
    }
    burbuja.appendChild(el("div", "hora", formatearHora(mensaje.creado_en)));
    contenedor.appendChild(burbuja);

    if (!enVivo || propio || cercaDelFondo) bajarChat(enVivo);
  }).catch(() => {});
  return estado.colaPintado;
}

function bajarChat(suave) {
  const contenedor = $("mensajes");
  contenedor.scrollTo({ top: contenedor.scrollHeight, behavior: suave ? "smooth" : "auto" });
}

async function enviarTexto(evento) {
  evento.preventDefault();
  const input = $("input-texto");
  const texto = input.value.trim();
  if (!texto || !estado.conversacion) return;
  const btnEnviar = $("btn-enviar");
  btnEnviar.disabled = true;
  try {
    const destinatarios = await obtenerDestinatarios();
    const copias = await Cripto.cifrarParaDestinatarios(
      JSON.stringify({ texto }), destinatarios, contextoMensajes());
    const mensaje = await api(rutaConversacion("mensajes"), {
      method: "POST",
      body: { copias },
    });
    input.value = "";
    pintarMensaje(mensaje, true); // el eco WS se deduplica por id
    cargarConversaciones();
  } catch (e) {
    toast(e.message); // el texto se queda en el input para reintentar
  } finally {
    btnEnviar.disabled = false;
  }
}

// ─────────────── Archivos cifrados (solo dentro de la app) ───────────────

function tarjetaArchivo(mensaje, plano) {
  const esVideo = (plano.mime || "").startsWith("video/");
  const tarjeta = el("div", "tarjeta-archivo");
  tarjeta.appendChild(el("span", "icono-archivo", esVideo ? "🎬" : "🖼️"));
  const info = el("div", "info-archivo");
  info.appendChild(el("div", "titulo-archivo",
    esVideo ? "🔒 Video cifrado" : "🔒 Foto cifrada"));
  if (plano.nombre) info.appendChild(el("div", "nombre-archivo", plano.nombre));
  info.appendChild(el("div", "nombre-archivo", "Solo visible dentro de la app"));
  tarjeta.appendChild(info);
  tarjeta.appendChild(boton("Ver", "primario pequeno", () => verArchivo(mensaje, plano)));
  return tarjeta;
}

async function subirArchivo(evento) {
  const input = evento.target;
  const archivo = input.files && input.files[0];
  input.value = ""; // permite volver a elegir el mismo archivo
  if (!archivo || !estado.conversacion) return;
  if (!/^(image|video)\//.test(archivo.type)) {
    toast("Solo se pueden adjuntar fotos o videos.");
    return;
  }
  $("subiendo").hidden = false;
  try {
    const destinatarios = await obtenerDestinatarios();
    // Cifrar ANTES de subir: el servidor solo recibe el blob cifrado.
    const { bytesCifrados, claveArchivoB64, ivArchivoB64 } =
      await Cripto.cifrarArchivo(await archivo.arrayBuffer());
    const plano = JSON.stringify({
      tipo: "archivo",
      mime: archivo.type,
      nombre: archivo.name,
      claveArchivoB64,
      ivArchivoB64,
    });
    const copias = await Cripto.cifrarParaDestinatarios(
      plano, destinatarios, contextoMensajes());
    const formData = new FormData();
    formData.append("archivo",
      new Blob([bytesCifrados], { type: "application/octet-stream" }),
      "cifrado.bin");
    formData.append("copias", JSON.stringify(copias));
    const mensaje = await api(rutaConversacion("archivos"), {
      method: "POST",
      body: formData,
    });
    pintarMensaje(mensaje, true);
    cargarConversaciones();
  } catch (e) {
    toast("No se pudo subir: " + e.message);
  } finally {
    $("subiendo").hidden = true;
  }
}

/**
 * Baja el blob cifrado, lo descifra en memoria y lo muestra en el visor
 * interno. Sin enlace de descarga, sin abrir fuera, sin guardar en galería:
 * el blob URL se revoca al cerrar. (Las capturas de pantalla no se pueden
 * impedir; la nota del visor lo dice.)
 */
async function verArchivo(mensaje, plano) {
  try {
    toast("🔒 Descifrando…");
    const cifrado = await bajarArchivoCifrado(mensaje.archivo_id);
    const claro = await Cripto.descifrarArchivo(
      cifrado, plano.claveArchivoB64, plano.ivArchivoB64);
    cerrarVisor();
    estado.visorUrl = URL.createObjectURL(
      new Blob([claro], { type: plano.mime || "application/octet-stream" }));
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
      nodo.alt = plano.nombre || "Foto cifrada";
      nodo.draggable = false;
    }
    nodo.src = estado.visorUrl;
    nodo.addEventListener("contextmenu", (e) => e.preventDefault());
    media.appendChild(nodo);
    $("visor-titulo").textContent = "🔒 " + (plano.nombre || "Archivo cifrado");
    $("visor").hidden = false;
  } catch (e) {
    toast("No se pudo abrir: " + e.message);
  }
}

function cerrarVisor() {
  const media = $("visor-media");
  const video = media.querySelector("video");
  if (video) video.pause();
  media.replaceChildren();
  if (estado.visorUrl) {
    URL.revokeObjectURL(estado.visorUrl);
    estado.visorUrl = null;
  }
  $("visor").hidden = true;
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
  const ahora = new Date();
  for (const { evento, plano } of descifrados) {
    const li = el("li", new Date(evento.fecha_hora) < ahora ? "pasado" : "");
    const info = el("div", "evento-info");
    info.appendChild(el("div", "titulo",
      plano ? plano.titulo : "🔒 Evento cifrado"));
    info.appendChild(el("div", "cuando", cuandoEs(evento.fecha_hora)));
    if (plano && plano.descripcion) {
      info.appendChild(el("div", "descripcion", plano.descripcion));
    } else if (!plano) {
      info.appendChild(el("div", "descripcion",
        "No se pudo descifrar (clave distinta)."));
    }
    li.appendChild(info);
    if (evento.creado_por === estado.usuario.id) {
      const btn = boton("🗑", "fantasma", () =>
        borrarEvento(evento, plano ? plano.titulo : "evento cifrado"));
      btn.title = "Borrar evento";
      li.appendChild(btn);
    }
    lista.appendChild(li);
  }
}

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
  toast("🔔 Recordatorio: " + titulo + (cuando ? " (" + cuando + ")" : ""), "recordatorio");
  if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
  if ("Notification" in window && Notification.permission === "granted") {
    new Notification("🔔 " + titulo, { body: cuando || "Recordatorio de tu conversación" });
  }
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
    const btn = boton("📞 Llamar", "primario", () =>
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
  enviarWS({ tipo: "senal", para, sala_id: llamada.salaId, datos });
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

// ── Saliente (desde Amigos, DM o presencia del grupo) ──

async function iniciarLlamada(usuario, salaId) {
  if (llamada.estado !== "libre") return;
  try {
    llamada.streamLocal = await obtenerMicrofono();
  } catch {
    toast("No se pudo acceder al micrófono. Revisa el permiso.");
    return;
  }
  llamada.estado = "llamando";
  llamada.parId = usuario.id;
  llamada.parNombre = usuario.nombre;
  llamada.salaId = salaId != null ? salaId : null;
  mostrarPantallaLlamada("Llamando…");
  enviarSenal(usuario.id, { clase: "invitacion" });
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
  pintarAmigos();
  actualizarBotonLlamarDM();
}

// ───────────────────────── Arranque ─────────────────────────

function iniciar() {
  $("auth-servidor").value = estado.servidor;
  $("tab-login").addEventListener("click", () => ponerModoAuth("login"));
  $("tab-registro").addEventListener("click", () => ponerModoAuth("registro"));
  $("form-auth").addEventListener("submit", enviarAuth);
  $("btn-comprobar-estado").addEventListener("click", comprobarEstado);
  $("btn-salir-espera").addEventListener("click", cerrarSesion);
  $("btn-salir").addEventListener("click", cerrarSesion);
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
  $("input-archivo").addEventListener("change", subirArchivo);
  $("form-evento").addEventListener("submit", crearEvento);
  $("btn-cerrar-visor").addEventListener("click", cerrarVisor);
  $("btn-aceptar").addEventListener("click", aceptarLlamada);
  $("btn-rechazar").addEventListener("click", rechazarLlamada);
  $("btn-colgar").addEventListener("click", () => terminarLlamada(true));
  $("btn-mute").addEventListener("click", alternarMute);

  if (estado.token && estado.usuario) {
    entrarApp(); // sesión guardada; /api/yo valida estado y token
  } else {
    mostrarVista("auth");
  }
}

document.addEventListener("DOMContentLoaded", iniciar);
