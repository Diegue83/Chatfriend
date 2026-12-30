"use strict";
/*
 * Chatfriend — cifrado de extremo a extremo (E2EE) en el cliente.
 *
 * Modelo (v1, deliberadamente simple):
 *   - Cada usuario tiene UNA identidad ECDH P-256 por dispositivo y servidor.
 *     La clave privada nunca sale del dispositivo; la pública (JWK) se
 *     registra en el servidor para que otros puedan cifrarle copias.
 *   - Para cada pareja (autor, destinatario) se deriva una clave simétrica:
 *       ECDH(autor_privada, destinatario_pública) [o al revés al descifrar]
 *       → HKDF-SHA-256 (salt "chatfriend-v1", info con los ids ordenados)
 *       → AES-GCM-256.
 *     La copia para uno mismo usa ECDH con la propia clave pública.
 *   - Cada mensaje/evento se cifra UNA VEZ POR DESTINATARIO (fan-out):
 *     IV aleatorio de 12 bytes por copia y AAD = contexto|autor|destinatario,
 *     de modo que una copia no se puede reenviar a otra conversación ni
 *     atribuir a otro autor sin que AES-GCM lo detecte.
 *     Contextos: "sala:{id}", "dm:{minId}:{maxId}", "evento:sala:{id}".
 *   - Los archivos se cifran con una clave AES-GCM aleatoria por archivo;
 *     esa clave viaja dentro del plaintext cifrado de cada copia. El servidor
 *     solo guarda bytes cifrados y metadatos (quién, cuándo, tamaño).
 *
 * Limitaciones conocidas: no hay Double Ratchet ni forward secrecy completo
 * (si se compromete la clave privada de un dispositivo, se puede descifrar
 * todo el historial cifrado para esa clave), no hay multi-dispositivo (una
 * identidad por dispositivo; registrar otra reemplaza la anterior y los
 * mensajes cifrados para la clave anterior dejan de poder leerse) y perder
 * el dispositivo = perder el historial. Ver app/README.md.
 *
 * Almacenamiento de la identidad: IndexedDB, con la clave privada como
 * CryptoKey NO extraíble (no se puede exportar ni leer desde JS; solo usar).
 * Fallback si IndexedDB no está disponible o no acepta guardar CryptoKeys
 * (navegadores muy viejos / modos restringidos): se genera un par extraíble
 * y se guarda el JWK privado en localStorage. Es menos seguro (cualquier
 * script en el origen podría leerlo), pero mantiene la identidad estable
 * entre sesiones; sin eso cada recarga generaría una clave nueva y todo el
 * historial quedaría ilegible. El fallback se documenta también en el README.
 *
 * Requiere WebCrypto (crypto.subtle): contexto seguro (https, localhost o el
 * origen propio de Tauri). Sin eso, asegurarIdentidad() rechaza con error.
 *
 * Sin módulos ES a propósito: se carga con <script defer> antes de main.js
 * y expone window.Cripto.
 */

(function () {
  const SALT = "chatfriend-v1";
  const BD_NOMBRE = "chatfriend-cripto";
  const BD_ALMACEN = "identidades";
  const LS_PREFIJO = "chatfriend.identidadFallback.";

  // Identidad activa (la fija asegurarIdentidad).
  let identidad = null; // { servidor, usuarioId, privada, publicaJwkString }

  // Cache de claves de pareja derivadas: "minId:maxId|jwkPublicaDelOtro" -> Promise<CryptoKey>.
  // Incluir el JWK en la clave de cache hace que un cambio de clave del otro
  // derive una clave nueva en vez de reutilizar la anterior.
  const cacheParejas = new Map();
  const cacheHuellas = new Map(); // jwkString -> Promise<string>

  const codificador = new TextEncoder();
  const decodificador = new TextDecoder();

  function subtle() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Este dispositivo/navegador no ofrece WebCrypto (crypto.subtle). " +
        "El cifrado de extremo a extremo necesita un contexto seguro: " +
        "abre la app por https (o localhost) e inténtalo de nuevo."
      );
    }
    return window.crypto.subtle;
  }

  // ───────────────────────── Base64 ─────────────────────────

  function bytesABase64(bytes) {
    const vista = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binario = "";
    const TROZO = 0x8000; // evitar reventar la pila con String.fromCharCode(...todo)
    for (let i = 0; i < vista.length; i += TROZO) {
      binario += String.fromCharCode.apply(null, vista.subarray(i, i + TROZO));
    }
    return btoa(binario);
  }

  function base64ABytes(base64) {
    const binario = atob(base64);
    const bytes = new Uint8Array(binario.length);
    for (let i = 0; i < binario.length; i++) bytes[i] = binario.charCodeAt(i);
    return bytes;
  }

  // ───────────────────────── Claves públicas JWK ─────────────────────────

  /** JWK público canónico: solo kty/crv/x/y, siempre en el mismo orden. */
  function jwkPublicoCanonico(jwk) {
    return JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
  }

  async function importarPublica(jwkString) {
    const jwk = typeof jwkString === "string" ? JSON.parse(jwkString) : jwkString;
    if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
      throw new Error("Clave pública no válida (se espera JWK EC P-256).");
    }
    return subtle().importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    );
  }

  /**
   * Huella legible de una clave pública: SHA-256 de su codificación SPKI,
   * en hex mayúsculas agrupado de 4 en 4. Sirve para verificar por otro
   * canal que la clave que el servidor entrega es la de tu amigo.
   */
  function huellaDeClavePublica(jwkString) {
    if (!cacheHuellas.has(jwkString)) {
      cacheHuellas.set(jwkString, (async () => {
        const publica = await importarPublica(jwkString);
        const spki = await subtle().exportKey("spki", publica);
        const resumen = await subtle().digest("SHA-256", spki);
        const hex = Array.from(new Uint8Array(resumen))
          .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
          .join("");
        return hex.replace(/(.{4})(?=.)/g, "$1 ");
      })());
    }
    return cacheHuellas.get(jwkString);
  }

  // ───────────────────────── IndexedDB ─────────────────────────

  function abrirBD() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) {
        reject(new Error("IndexedDB no disponible"));
        return;
      }
      const peticion = window.indexedDB.open(BD_NOMBRE, 1);
      peticion.onupgradeneeded = () => {
        peticion.result.createObjectStore(BD_ALMACEN);
      };
      peticion.onsuccess = () => resolve(peticion.result);
      peticion.onerror = () => reject(peticion.error || new Error("IndexedDB falló"));
    });
  }

  function idbOperacion(modo, operacion) {
    return abrirBD().then((bd) => new Promise((resolve, reject) => {
      const tx = bd.transaction(BD_ALMACEN, modo);
      const peticion = operacion(tx.objectStore(BD_ALMACEN));
      peticion.onsuccess = () => resolve(peticion.result);
      peticion.onerror = () => reject(peticion.error || new Error("IndexedDB falló"));
      tx.oncomplete = () => bd.close();
      tx.onerror = () => reject(tx.error || new Error("IndexedDB falló"));
    }));
  }

  const idbLeer = (clave) => idbOperacion("readonly", (almacen) => almacen.get(clave));
  const idbGuardar = (clave, valor) =>
    idbOperacion("readwrite", (almacen) => almacen.put(valor, clave));

  // ───────────────────────── Identidad ─────────────────────────

  function claveAlmacen(servidor, usuarioId) {
    return servidor + "::" + usuarioId;
  }

  async function generarPar(extraible) {
    return subtle().generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      extraible,
      ["deriveBits"]
    );
  }

  /**
   * Asegura que exista la identidad de (servidor, usuarioId) en este
   * dispositivo y la deja activa para cifrar/descifrar.
   * Devuelve { clavePublicaJwkString, huella, esNueva }.
   * esNueva=true significa que se acaba de generar: si el servidor ya tenía
   * otra clave registrada para ti, los mensajes anteriores (cifrados para
   * aquella) no se podrán descifrar en este dispositivo.
   */
  async function asegurarIdentidad(servidor, usuarioId) {
    subtle(); // falla pronto y con mensaje claro si no hay WebCrypto
    const clave = claveAlmacen(servidor, usuarioId);

    // 1) Intentar cargar la identidad guardada en IndexedDB.
    try {
      const guardada = await idbLeer(clave);
      if (guardada && guardada.privada && guardada.publicaJwkString) {
        identidad = {
          servidor, usuarioId,
          privada: guardada.privada,
          publicaJwkString: guardada.publicaJwkString,
        };
        return {
          clavePublicaJwkString: identidad.publicaJwkString,
          huella: await huellaDeClavePublica(identidad.publicaJwkString),
          esNueva: false,
        };
      }
    } catch {
      // Sin IndexedDB usable: se sigue al fallback de localStorage.
    }

    // 1b) Fallback de una sesión anterior (IndexedDB no aceptó la clave).
    const recuperada = await cargarFallback(clave);
    if (recuperada) {
      identidad = { servidor, usuarioId, ...recuperada };
      return {
        clavePublicaJwkString: identidad.publicaJwkString,
        huella: await huellaDeClavePublica(identidad.publicaJwkString),
        esNueva: false,
      };
    }

    // 2) Generar una identidad nueva. Privada no extraíble si es viable:
    //    con extractable=false la pública sigue pudiendo exportarse.
    let par;
    let publicaJwkString;
    try {
      par = await generarPar(false);
      publicaJwkString = jwkPublicoCanonico(
        await subtle().exportKey("jwk", par.publicKey));
    } catch {
      par = await generarPar(true);
      publicaJwkString = jwkPublicoCanonico(
        await subtle().exportKey("jwk", par.publicKey));
    }

    // 3) Guardarla: IndexedDB (CryptoKey tal cual) o, si eso falla,
    //    fallback localStorage con JWK privado (requiere par extraíble).
    try {
      await idbGuardar(clave, {
        privada: par.privateKey,
        publicaJwkString,
        creadaEn: new Date().toISOString(),
      });
    } catch {
      if (!par.privateKey.extractable) {
        par = await generarPar(true);
        publicaJwkString = jwkPublicoCanonico(
          await subtle().exportKey("jwk", par.publicKey));
      }
      const privadaJwk = await subtle().exportKey("jwk", par.privateKey);
      try {
        localStorage.setItem(LS_PREFIJO + clave, JSON.stringify({
          privadaJwk, publicaJwkString,
        }));
      } catch {
        // Ni IndexedDB ni localStorage: la identidad vivirá solo en memoria
        // durante esta sesión (al recargar se generará otra y el historial
        // anterior quedará ilegible). No hay mejor opción en ese entorno.
      }
    }

    identidad = { servidor, usuarioId, privada: par.privateKey, publicaJwkString };
    cacheParejas.clear();
    return {
      clavePublicaJwkString: publicaJwkString,
      huella: await huellaDeClavePublica(publicaJwkString),
      esNueva: true,
    };
  }

  async function cargarFallback(clave) {
    try {
      const crudo = localStorage.getItem(LS_PREFIJO + clave);
      if (!crudo) return null;
      const { privadaJwk, publicaJwkString } = JSON.parse(crudo);
      const privada = await subtle().importKey(
        "jwk", privadaJwk,
        { name: "ECDH", namedCurve: "P-256" },
        false, ["deriveBits"]
      );
      return { privada, publicaJwkString };
    } catch {
      return null;
    }
  }

  function exigirIdentidad() {
    if (!identidad) {
      throw new Error("Identidad de cifrado no inicializada (falta asegurarIdentidad).");
    }
    return identidad;
  }

  // ───────────────────────── Clave de pareja ─────────────────────────

  /**
   * Clave AES-GCM compartida por la pareja (yo, otroId) usando la clave
   * pública del otro. ECDH es simétrico: el otro deriva la misma clave con
   * su privada y mi pública. Para la copia propia, otroId = mi id y la
   * pública es la mía.
   */
  function claveDePareja(otroId, clavePublicaOtroJwkString) {
    const yo = exigirIdentidad();
    const minId = Math.min(yo.usuarioId, otroId);
    const maxId = Math.max(yo.usuarioId, otroId);
    const claveCache = minId + ":" + maxId + "|" + clavePublicaOtroJwkString;
    if (!cacheParejas.has(claveCache)) {
      cacheParejas.set(claveCache, (async () => {
        const publicaOtro = await importarPublica(clavePublicaOtroJwkString);
        const secreto = await subtle().deriveBits(
          { name: "ECDH", public: publicaOtro },
          yo.privada,
          256
        );
        const materialHkdf = await subtle().importKey(
          "raw", secreto, "HKDF", false, ["deriveKey"]);
        return subtle().deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: codificador.encode(SALT),
            info: codificador.encode(
              "chatfriend-v1:pareja:" + minId + ":" + maxId),
          },
          materialHkdf,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
      })());
    }
    return cacheParejas.get(claveCache);
  }

  function aad(contexto, autorId, destinatarioId) {
    return codificador.encode(contexto + "|" + autorId + "|" + destinatarioId);
  }

  // ───────────────────────── Cifrar / descifrar copias ─────────────────────────

  /**
   * Cifra textoPlanoString una vez por destinatario.
   * destinatarios: [{id, clave_publica}] (debe incluirme a mí para poder
   * leer mis propios mensajes; mi copia usa mi propia clave pública).
   * Devuelve copias [{destinatario_id, iv, ciphertext}] en base64.
   */
  async function cifrarParaDestinatarios(textoPlanoString, destinatarios, contextoAAD) {
    const yo = exigirIdentidad();
    const plano = codificador.encode(textoPlanoString);
    const copias = [];
    for (const destinatario of destinatarios) {
      const clavePublica = destinatario.id === yo.usuarioId
        ? yo.publicaJwkString
        : destinatario.clave_publica;
      if (!clavePublica) {
        throw new Error("El usuario " + destinatario.id + " no tiene clave pública.");
      }
      const clave = await claveDePareja(destinatario.id, clavePublica);
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const cifrado = await subtle().encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: aad(contextoAAD, yo.usuarioId, destinatario.id),
        },
        clave,
        plano
      );
      copias.push({
        destinatario_id: destinatario.id,
        iv: bytesABase64(iv),
        ciphertext: bytesABase64(new Uint8Array(cifrado)),
      });
    }
    return copias;
  }

  /**
   * Descifra MI copia de un mensaje/evento. clavePublicaAutorJwkString es la
   * clave pública del autor (si el autor soy yo, puede ser null: se usa la
   * mía actual). Lanza si la copia no era para esta clave o fue manipulada.
   */
  async function descifrarCopia(copia, clavePublicaAutorJwkString, contextoAAD, autorId, miId) {
    const yo = exigirIdentidad();
    const clavePublicaAutor = autorId === miId && !clavePublicaAutorJwkString
      ? yo.publicaJwkString
      : clavePublicaAutorJwkString;
    if (!clavePublicaAutor) {
      throw new Error("No se conoce la clave pública del autor " + autorId + ".");
    }
    const clave = await claveDePareja(autorId, clavePublicaAutor);
    const plano = await subtle().decrypt(
      {
        name: "AES-GCM",
        iv: base64ABytes(copia.iv),
        additionalData: aad(contextoAAD, autorId, miId),
      },
      clave,
      base64ABytes(copia.ciphertext)
    );
    return decodificador.decode(plano);
  }

  // ───────────────────────── Archivos ─────────────────────────

  /**
   * Cifra los bytes de un archivo con una clave AES-GCM aleatoria de un
   * solo uso. La clave y el IV viajan dentro del plaintext cifrado de cada
   * copia del mensaje (ver main.js); el servidor solo ve el blob cifrado.
   * Devuelve { bytesCifrados: Uint8Array, claveArchivoB64, ivArchivoB64 }.
   */
  async function cifrarArchivo(bytes) {
    const clave = await subtle().generateKey(
      { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const cifrado = await subtle().encrypt(
      { name: "AES-GCM", iv }, clave, bytes);
    const claveCruda = await subtle().exportKey("raw", clave);
    return {
      bytesCifrados: new Uint8Array(cifrado),
      claveArchivoB64: bytesABase64(new Uint8Array(claveCruda)),
      ivArchivoB64: bytesABase64(iv),
    };
  }

  /** Descifra un blob bajado del servidor. Devuelve ArrayBuffer en claro. */
  async function descifrarArchivo(bytesCifrados, claveArchivoB64, ivArchivoB64) {
    const clave = await subtle().importKey(
      "raw", base64ABytes(claveArchivoB64),
      { name: "AES-GCM" }, false, ["decrypt"]);
    return subtle().decrypt(
      { name: "AES-GCM", iv: base64ABytes(ivArchivoB64) },
      clave,
      bytesCifrados
    );
  }

  window.Cripto = {
    asegurarIdentidad,
    cifrarParaDestinatarios,
    descifrarCopia,
    huellaDeClavePublica,
    cifrarArchivo,
    descifrarArchivo,
    bytesABase64,
    base64ABytes,
  };
})();
