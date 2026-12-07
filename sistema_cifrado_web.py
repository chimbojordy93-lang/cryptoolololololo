"""
Sistema de Encriptación y Descifrado Simétrico (AES y Fernet).
Listo para red local (0.0.0.0), localhost y despliegue gratuito en la nube (Render).

Funcionalidades:
- Selector de variantes AES: AES-256-GCM, AES-128-GCM, AES-256-CBC y AES-128-CBC.
- Algoritmo Fernet (AES-128-CBC + HMAC-SHA256).
- Contador de usuarios activos en tiempo real (latido /ping).
- Modo Encriptar texto, Descifrar texto y Archivo (.enc).
- Exportación a archivos .txt y .pem.

Requisitos:
    pip install -r requirements.txt

Ejecución local:
    python sistema_cifrado_web.py
"""

import base64
import json
import os
import socket
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "0.0.0.0"
PUERTO = int(os.environ.get("PORT", 8000))
ES_NUBE = bool(os.environ.get("PORT"))
CARPETA_SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archivos_guardados")
LIMITE_ARCHIVO_BYTES = 10 * 1024 * 1024  # 10 MB

VARIANTES_AES = {
    "aes-256-gcm": {"bits": 256, "modo": "GCM", "nombre": "AES-256-GCM"},
    "aes-128-gcm": {"bits": 128, "modo": "GCM", "nombre": "AES-128-GCM"},
    "aes-256-cbc": {"bits": 256, "modo": "CBC", "nombre": "AES-256-CBC (PKCS7)"},
    "aes-128-cbc": {"bits": 128, "modo": "CBC", "nombre": "AES-128-CBC (PKCS7)"},
}

SESIONES_ACTIVAS: dict[str, float] = {}
BLOQUEO_SESIONES = threading.Lock()
TIEMPO_EXPIRACION_SEG = 15


def obtener_ip_local() -> str:
    """Obtiene la IP local de la máquina en la red Wi-Fi/LAN."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def registrar_ping(session_id: str) -> int:
    """Actualiza la actividad de un usuario y devuelve el total de usuarios activos."""
    ahora = time.time()
    with BLOQUEO_SESIONES:
        if session_id:
            SESIONES_ACTIVAS[session_id] = ahora
        expiradas = [
            sid for sid, ultimo in SESIONES_ACTIVAS.items()
            if (ahora - ultimo) > TIEMPO_EXPIRACION_SEG
        ]
        for sid in expiradas:
            del SESIONES_ACTIVAS[sid]
        return len(SESIONES_ACTIVAS)


def eliminar_sesion(session_id: str) -> int:
    """Elimina una sesión al cerrar pestaña o salir y devuelve el total restante."""
    with BLOQUEO_SESIONES:
        SESIONES_ACTIVAS.pop(session_id, None)
        return len(SESIONES_ACTIVAS)


# ==============================================================================
# UTILIDADES PARA FORMATO PEM Y ARCHIVOS
# ==============================================================================

def formatear_pem(clave_texto: str, algoritmo: str) -> str:
    """Envuelve una clave simétrica en encabezados estándar estilo PEM."""
    etiqueta = f"{algoritmo.upper()} SYMMETRIC KEY"
    return f"-----BEGIN {etiqueta}-----\n{clave_texto.strip()}\n-----END {etiqueta}-----\n"


def limpiar_clave_pem(entrada_clave: str) -> str:
    """Extrae la clave limpia si el usuario pegó el contenido de un archivo .pem."""
    lineas = [
        linea.strip()
        for linea in entrada_clave.strip().splitlines()
        if linea.strip() and not linea.strip().startswith("-----")
    ]
    return "".join(lineas)


# ==============================================================================
# LÓGICA CRIPTOGRÁFICA (AES-128/256 en GCM/CBC y FERNET)
# ==============================================================================

def cifrar_bytes(datos_bytes: bytes, algoritmo: str) -> tuple[str, bytes, str]:
    """
    Cifra bytes usando la variante AES elegida o Fernet.
    Devuelve: (clave_en_texto, bytes_cifrados, nombre_legible).
    """
    if algoritmo in VARIANTES_AES:
        spec = VARIANTES_AES[algoritmo]
        tam_bytes_clave = spec["bits"] // 8
        clave = os.urandom(tam_bytes_clave)

        if spec["modo"] == "GCM":
            nonce = os.urandom(12)  # 96 bits para GCM
            criptograma = AESGCM(clave).encrypt(nonce, datos_bytes, None)
            paquete = nonce + criptograma
        else:
            iv = os.urandom(16)  # 128 bits para bloque AES-CBC
            padder = padding.PKCS7(128).padder()
            datos_rellenos = padder.update(datos_bytes) + padder.finalize()
            cifrador = Cipher(algorithms.AES(clave), modes.CBC(iv)).encryptor()
            criptograma = cifrador.update(datos_rellenos) + cifrador.finalize()
            paquete = iv + criptograma

        return base64.b64encode(clave).decode("utf-8"), paquete, spec["nombre"]

    elif algoritmo == "fernet":
        clave_fernet = Fernet.generate_key()
        token = Fernet(clave_fernet).encrypt(datos_bytes)
        return clave_fernet.decode("utf-8"), token, "Fernet (AES-128-CBC + HMAC-SHA256)"

    raise ValueError("Algoritmo no válido.")


def descifrar_bytes(datos_cifrados: bytes, clave_texto: str, algoritmo: str) -> tuple[bytes, str]:
    """
    Descifra bytes usando la clave recibida y el algoritmo seleccionado.
    Devuelve: (bytes_originales, nombre_legible).
    """
    clave_limpia = limpiar_clave_pem(clave_texto)

    if algoritmo in VARIANTES_AES:
        spec = VARIANTES_AES[algoritmo]
        clave_bytes = base64.b64decode(clave_limpia)
        if len(clave_bytes) != spec["bits"] // 8:
            raise ValueError(f"La clave debe medir {spec['bits']} bits para {spec['nombre']}.")

        if spec["modo"] == "GCM":
            if len(datos_cifrados) < 13:
                raise ValueError("Datos cifrados incompletos para GCM.")
            nonce = datos_cifrados[:12]
            criptograma = datos_cifrados[12:]
            original = AESGCM(clave_bytes).decrypt(nonce, criptograma, None)
        else:
            if len(datos_cifrados) < 32:
                raise ValueError("Datos cifrados incompletos para CBC.")
            iv = datos_cifrados[:16]
            criptograma = datos_cifrados[16:]
            descifrador = Cipher(algorithms.AES(clave_bytes), modes.CBC(iv)).decryptor()
            datos_rellenos = descifrador.update(criptograma) + descifrador.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            original = unpadder.update(datos_rellenos) + unpadder.finalize()

        return original, spec["nombre"]

    elif algoritmo == "fernet":
        original = Fernet(clave_limpia.encode("utf-8")).decrypt(datos_cifrados)
        return original, "Fernet (AES-128-CBC + HMAC-SHA256)"

    raise ValueError("Algoritmo no válido.")


# ==============================================================================
# INTERFAZ WEB MINIMALISTA (ESTILO CONSOLA MONOCROMÁTICA / CREMA)
# ==============================================================================

HTML_PAGINA = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Consola Criptográfica — Clave Privada</title>
  <style>
    :root {
      --bg: #F6F4EF;
      --surface: #FDFCF9;
      --border: #DDD8CE;
      --ink: #181816;
      --muted: #6E6A63;
      --accent: #181816;
      --accent-hover: #333330;
      --console-bg: #F0EDE6;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background-color: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      min-height: 100vh;
      display: flex;
      justify-content: center;
      align-items: flex-start;
      padding: 36px 16px;
      line-height: 1.5;
    }

    .ventana {
      width: 100%;
      max-width: 780px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      box-shadow: 0 8px 24px rgba(24, 24, 22, 0.05);
      overflow: hidden;
    }

    .barra-titulo {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 12px 18px;
      background: var(--console-bg);
      border-bottom: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: var(--muted);
    }

    .puntos { display: flex; gap: 6px; align-items: center; }
    .punto { width: 10px; height: 10px; border-radius: 50%; background: #CFCAC0; }

    .usuarios-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 3px 10px;
      border-radius: 999px;
      color: var(--ink);
      font-size: 11.5px;
    }

    .indicador-activo { width: 7px; height: 7px; border-radius: 50%; background: var(--ink); }

    .contenido { padding: 28px; }
    h1 { font-size: 18px; font-weight: 600; letter-spacing: -0.01em; margin-bottom: 4px; }
    .subtitulo { font-size: 13px; color: var(--muted); margin-bottom: 22px; }

    .etiqueta {
      display: block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 8px;
    }

    .menu-grid {
      display: grid;
      grid-template-columns: 1fr 1fr auto;
      gap: 10px;
      margin-bottom: 16px;
    }

    .variantes-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 8px;
      margin-bottom: 18px;
    }

    .modo-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-bottom: 20px;
    }

    .submodo-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 14px;
    }

    .btn-opcion {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--ink);
      padding: 10px 10px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      cursor: pointer;
      transition: all 0.15s ease;
      text-align: center;
    }

    .btn-opcion:hover { background: var(--console-bg); }
    .btn-opcion.activo { background: var(--ink); color: var(--surface); border-color: var(--ink); }
    .btn-salir { color: var(--muted); padding: 10px 14px; }

    textarea, input[type="file"] {
      width: 100%;
      padding: 11px 13px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--bg);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      margin-bottom: 14px;
      outline: none;
    }

    textarea { min-height: 88px; resize: vertical; }
    textarea:focus { border-color: var(--ink); background: var(--surface); }

    .acciones {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 22px;
    }

    .grupo-botones { display: flex; gap: 8px; flex-wrap: wrap; }

    .btn-ejecutar {
      background: var(--accent);
      color: var(--surface);
      border: none;
      padding: 10px 18px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      cursor: pointer;
    }
    .btn-ejecutar:hover { background: var(--accent-hover); }

    .btn-secundario {
      background: transparent;
      color: var(--ink);
      border: 1px solid var(--border);
      padding: 9px 14px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      cursor: pointer;
    }
    .btn-secundario:hover { background: var(--console-bg); }
    .btn-secundario:disabled { opacity: 0.45; cursor: not-allowed; }

    .estado {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: var(--muted);
    }

    .consola {
      background: var(--console-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 18px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
    }

    .consola-vacia { color: var(--muted); }
    .fila-resultado { margin-bottom: 14px; }
    .fila-resultado:last-child { margin-bottom: 0; }
    .clave-campo {
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 3px;
    }
    .valor-campo {
      color: var(--ink);
      word-break: break-all;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 8px 10px;
      border-radius: 4px;
    }
    .error { color: var(--ink); border-left: 3px solid var(--ink); padding-left: 10px; }
    .oculto { display: none; }

    @media (max-width: 600px) {
      .variantes-grid { grid-template-columns: repeat(2, 1fr); }
    }
  </style>
</head>
<body>
  <main class="ventana">
    <div class="barra-titulo">
      <div class="puntos">
        <span class="punto"></span>
        <span class="punto"></span>
        <span class="punto"></span>
        <span style="margin-left: 8px;">consola_criptografia.py</span>
      </div>
      <div class="usuarios-badge" title="Usuarios con la página abierta en los últimos 15 segundos">
        <span class="indicador-activo"></span>
        <span>Usuarios activos: <strong id="contador-usuarios">1</strong></span>
      </div>
    </div>

    <div class="contenido">
      <h1>Sistema de Encriptación y Descifrado Simétrico</h1>
      <p class="subtitulo">Práctica N° 2 · AES (128/256 · GCM/CBC) y Fernet · Texto, Archivos y .txt / .pem</p>

      <span class="etiqueta">1. Selecciona el algoritmo</span>
      <div class="menu-grid">
        <button type="button" class="btn-opcion activo" data-familia="aes" onclick="seleccionarFamilia('aes', this)">
          [1] AES
        </button>
        <button type="button" class="btn-opcion" data-familia="fernet" onclick="seleccionarFamilia('fernet', this)">
          [2] Fernet
        </button>
        <button type="button" class="btn-opcion btn-salir" onclick="salirSesion()">
          [3] Salir
        </button>
      </div>

      <!-- Selector de variantes AES -->
      <div id="panel-variantes-aes">
        <span class="etiqueta">Variante AES (tamaño de clave y modo)</span>
        <div class="variantes-grid">
          <button type="button" class="btn-opcion activo" data-var="aes-256-gcm" onclick="seleccionarVariante('aes-256-gcm', this)">
            AES-256-GCM
          </button>
          <button type="button" class="btn-opcion" data-var="aes-128-gcm" onclick="seleccionarVariante('aes-128-gcm', this)">
            AES-128-GCM
          </button>
          <button type="button" class="btn-opcion" data-var="aes-256-cbc" onclick="seleccionarVariante('aes-256-cbc', this)">
            AES-256-CBC
          </button>
          <button type="button" class="btn-opcion" data-var="aes-128-cbc" onclick="seleccionarVariante('aes-128-cbc', this)">
            AES-128-CBC
          </button>
        </div>
      </div>

      <span class="etiqueta">2. Operación</span>
      <div class="modo-grid">
        <button type="button" class="btn-opcion activo" data-modo="cifrar" onclick="seleccionarModo('cifrar', this)">
          Encriptar texto
        </button>
        <button type="button" class="btn-opcion" data-modo="descifrar" onclick="seleccionarModo('descifrar', this)">
          Descifrar texto
        </button>
        <button type="button" class="btn-opcion" data-modo="archivo" onclick="seleccionarModo('archivo', this)">
          Archivo (.enc)
        </button>
      </div>

      <div id="panel-cifrar">
        <label class="etiqueta" for="mensaje">3. Ingresa el texto a encriptar</label>
        <textarea id="mensaje" placeholder="Escribe aquí el mensaje secreto..."></textarea>
      </div>

      <div id="panel-descifrar" class="oculto">
        <label class="etiqueta" for="clave-recibida">3. Pega la clave secreta (Base64 o contenido .pem)</label>
        <textarea id="clave-recibida" style="min-height: 70px;" placeholder="Pega aquí la clave secreta o el bloque -----BEGIN ... KEY-----"></textarea>

        <label class="etiqueta" for="texto-cifrado">4. Pega el mensaje encriptado</label>
        <textarea id="texto-cifrado" placeholder="Pega aquí el criptograma recibido..."></textarea>
      </div>

      <div id="panel-archivo" class="oculto">
        <span class="etiqueta">3. Acción sobre el archivo (máx. 10 MB)</span>
        <div class="submodo-grid">
          <button type="button" class="btn-opcion activo" data-submodo="cifrar" onclick="seleccionarSubmodoArchivo('cifrar', this)">
            Encriptar archivo
          </button>
          <button type="button" class="btn-opcion" data-submodo="descifrar" onclick="seleccionarSubmodoArchivo('descifrar', this)">
            Descifrar archivo (.enc)
          </button>
        </div>

        <label class="etiqueta" for="input-archivo">4. Selecciona el archivo</label>
        <input type="file" id="input-archivo" />

        <div id="bloque-clave-archivo" class="oculto">
          <label class="etiqueta" for="clave-archivo">5. Pega la clave secreta (Base64 o .pem)</label>
          <textarea id="clave-archivo" style="min-height: 70px;" placeholder="Pega aquí la clave secreta o el bloque -----BEGIN ... KEY-----"></textarea>
        </div>
      </div>

      <div class="acciones">
        <div class="grupo-botones">
          <button type="button" class="btn-ejecutar" onclick="ejecutarOperacion()">
            &gt; Ejecutar
          </button>
          <button type="button" id="btn-guardar-txt" class="btn-secundario" onclick="guardarArchivoTexto('txt')" disabled>
            Guardar .txt
          </button>
          <button type="button" id="btn-guardar-pem" class="btn-secundario" onclick="guardarArchivoTexto('pem')" disabled>
            Guardar clave .pem
          </button>
        </div>
        <span class="estado" id="estado">AES-256-GCM</span>
      </div>

      <span class="etiqueta">Salida de consola</span>
      <section class="consola" id="consola">
        <div class="consola-vacia">Esperando entrada del usuario...</div>
      </section>
    </div>
  </main>

  <script>
    let familiaActual = "aes";
    let varianteAes = "aes-256-gcm";
    let modoActual = "cifrar";
    let submodoArchivo = "cifrar";
    let ultimoResultado = null;

    function obtenerAlgoritmoActivo() {
      return familiaActual === "aes" ? varianteAes : "fernet";
    }

    let sessionId = sessionStorage.getItem("cripto_session_id");
    if (!sessionId) {
      sessionId = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID()
        : "u_" + Math.random().toString(36).slice(2);
      sessionStorage.setItem("cripto_session_id", sessionId);
    }

    async function enviarPing() {
      try {
        const resp = await fetch("/ping", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: sessionId })
        });
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById("contador-usuarios").textContent = data.usuarios_activos;
        }
      } catch (_) {}
    }

    enviarPing();
    const intervaloPing = setInterval(enviarPing, 5000);

    window.addEventListener("beforeunload", () => {
      navigator.sendBeacon("/salir_sesion", JSON.stringify({ session_id: sessionId }));
    });

    function seleccionarFamilia(fam, boton) {
      familiaActual = fam;
      document.querySelectorAll(".btn-opcion[data-familia]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("panel-variantes-aes").classList.toggle("oculto", fam !== "aes");
      document.getElementById("estado").textContent = obtenerAlgoritmoActivo().toUpperCase();
    }

    function seleccionarVariante(variante, boton) {
      varianteAes = variante;
      document.querySelectorAll(".btn-opcion[data-var]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("estado").textContent = variante.toUpperCase();
    }

    function seleccionarModo(modo, boton) {
      modoActual = modo;
      document.querySelectorAll(".btn-opcion[data-modo]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("panel-cifrar").classList.toggle("oculto", modo !== "cifrar");
      document.getElementById("panel-descifrar").classList.toggle("oculto", modo !== "descifrar");
      document.getElementById("panel-archivo").classList.toggle("oculto", modo !== "archivo");
      document.getElementById("estado").textContent = "Modo: " + modo;
    }

    function seleccionarSubmodoArchivo(submodo, boton) {
      submodoArchivo = submodo;
      document.querySelectorAll(".btn-opcion[data-submodo]").forEach(b => b.classList.remove("activo"));
      boton.classList.add("activo");
      document.getElementById("bloque-clave-archivo").classList.toggle("oculto", submodo !== "descifrar");
    }

    function arrayBufferABase64(buffer) {
      const bytes = new Uint8Array(buffer);
      let binario = "";
      const bloque = 0x8000;
      for (let i = 0; i < bytes.length; i += bloque) {
        binario += String.fromCharCode.apply(null, bytes.subarray(i, i + bloque));
      }
      return btoa(binario);
    }

    function descargarBase64(b64, nombreArchivo) {
      const binario = atob(b64);
      const bytes = new Uint8Array(binario.length);
      for (let i = 0; i < binario.length; i++) {
        bytes[i] = binario.charCodeAt(i);
      }
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = nombreArchivo;
      a.click();
      URL.revokeObjectURL(url);
    }

    async function ejecutarOperacion() {
      if (modoActual === "archivo") {
        await ejecutarArchivo();
        return;
      }

      const consola = document.getElementById("consola");
      const estado = document.getElementById("estado");
      const algoritmo = obtenerAlgoritmoActivo();
      let payload = { algoritmo: algoritmo, modo: modoActual };

      if (modoActual === "cifrar") {
        const mensaje = document.getElementById("mensaje").value;
        if (!mensaje.trim()) {
          consola.innerHTML = '<div class="error">Error: El texto a encriptar no puede estar vacío.</div>';
          return;
        }
        payload.mensaje = mensaje;
      } else {
        const clave = document.getElementById("clave-recibida").value;
        const cifrado = document.getElementById("texto-cifrado").value;
        if (!clave.trim() || !cifrado.trim()) {
          consola.innerHTML = '<div class="error">Error: Debes ingresar la clave secreta y el mensaje encriptado.</div>';
          return;
        }
        payload.clave = clave;
        payload.cifrado = cifrado;
      }

      estado.textContent = "Procesando...";
      try {
        const resp = await fetch("/procesar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        const datos = await resp.json();

        if (!resp.ok) {
          consola.innerHTML = `<div class="error">${escaparHTML(datos.error || "Error al procesar.")}</div>`;
          estado.textContent = "Error";
          return;
        }

        ultimoResultado = datos;
        document.getElementById("btn-guardar-txt").disabled = false;
        document.getElementById("btn-guardar-pem").disabled = false;

        if (modoActual === "cifrar") {
          consola.innerHTML = `
            <div class="fila-resultado">
              <div class="clave-campo">Algoritmo ejecutado</div>
              <div class="valor-campo">${escaparHTML(datos.nombre_algoritmo)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Clave secreta generada</div>
              <div class="valor-campo">${escaparHTML(datos.clave_secreta)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Cantidad de caracteres del mensaje original</div>
              <div class="valor-campo">${datos.cantidad_caracteres}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje encriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_encriptado)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje desencriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_desencriptado)}</div>
            </div>
          `;
        } else {
          consola.innerHTML = `
            <div class="fila-resultado">
              <div class="clave-campo">Algoritmo utilizado</div>
              <div class="valor-campo">${escaparHTML(datos.nombre_algoritmo)}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Cantidad de caracteres recuperados</div>
              <div class="valor-campo">${datos.cantidad_caracteres}</div>
            </div>
            <div class="fila-resultado">
              <div class="clave-campo">Mensaje desencriptado</div>
              <div class="valor-campo">${escaparHTML(datos.mensaje_desencriptado)}</div>
            </div>
          `;
        }
        estado.textContent = "Completado";
      } catch (err) {
        consola.innerHTML = '<div class="error">No se pudo conectar con el servidor.</div>';
        estado.textContent = "Sin conexión";
      }
    }

    async function ejecutarArchivo() {
      const input = document.getElementById("input-archivo");
      const consola = document.getElementById("consola");
      const estado = document.getElementById("estado");
      const algoritmo = obtenerAlgoritmoActivo();

      if (!input.files || !input.files[0]) {
        consola.innerHTML = '<div class="error">Error: Selecciona un archivo primero.</div>';
        return;
      }

      const archivo = input.files[0];
      if (archivo.size > 10 * 1024 * 1024) {
        consola.innerHTML = '<div class="error">Error: El archivo supera el límite de 10 MB.</div>';
        return;
      }

      let clave = "";
      if (submodoArchivo === "descifrar") {
        clave = document.getElementById("clave-archivo").value;
        if (!clave.trim()) {
          consola.innerHTML = '<div class="error">Error: Debes pegar la clave secreta para descifrar el archivo.</div>';
          return;
        }
      }

      estado.textContent = "Procesando archivo...";
      try {
        const buffer = await archivo.arrayBuffer();
        const contenidoB64 = arrayBufferABase64(buffer);

        const resp = await fetch("/procesar_archivo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            algoritmo: algoritmo,
            submodo: submodoArchivo,
            nombre_archivo: archivo.name,
            contenido_b64: contenidoB64,
            clave: clave
          })
        });
        const datos = await resp.json();

        if (!resp.ok) {
          consola.innerHTML = `<div class="error">${escaparHTML(datos.error || "Error al procesar el archivo.")}</div>`;
          estado.textContent = "Error";
          return;
        }

        descargarBase64(datos.archivo_b64, datos.nombre_salida);

        ultimoResultado = {
          algoritmo: datos.algoritmo,
          nombre_algoritmo: datos.nombre_algoritmo,
          clave_secreta: datos.clave_secreta,
          cantidad_caracteres: datos.tamano_bytes + " bytes",
          mensaje_encriptado: "(Archivo binario: " + datos.nombre_salida + ")",
          mensaje_desencriptado: "(Operación completada sobre " + archivo.name + ")"
        };
        document.getElementById("btn-guardar-txt").disabled = false;
        document.getElementById("btn-guardar-pem").disabled = false;

        consola.innerHTML = `
          <div class="fila-resultado">
            <div class="clave-campo">Algoritmo ejecutado</div>
            <div class="valor-campo">${escaparHTML(datos.nombre_algoritmo)}</div>
          </div>
          <div class="fila-resultado">
            <div class="clave-campo">Archivo generado y descargado</div>
            <div class="valor-campo">${escaparHTML(datos.nombre_salida)} (${datos.tamano_bytes} bytes)</div>
          </div>
          <div class="fila-resultado">
            <div class="clave-campo">Clave secreta (${submodoArchivo === "cifrar" ? "guárdala en .pem para descifrar luego" : "utilizada"})</div>
            <div class="valor-campo">${escaparHTML(datos.clave_secreta)}</div>
          </div>
        `;
        estado.textContent = "Archivo descargado";
      } catch (err) {
        consola.innerHTML = '<div class="error">Error al leer o enviar el archivo.</div>';
        estado.textContent = "Error";
      }
    }

    async function guardarArchivoTexto(tipo) {
      if (!ultimoResultado) return;
      const estado = document.getElementById("estado");
      try {
        const resp = await fetch("/guardar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tipo: tipo, datos: ultimoResultado })
        });
        const res = await resp.json();
        if (!resp.ok) {
          estado.textContent = res.error || "Error al guardar";
          return;
        }

        const blob = new Blob([res.contenido], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = res.nombre_archivo;
        a.click();
        URL.revokeObjectURL(url);

        estado.textContent = `Descargado: ${res.nombre_archivo}`;
      } catch (err) {
        estado.textContent = "Error al guardar el archivo";
      }
    }

    async function salirSesion() {
      clearInterval(intervaloPing);
      try {
        const resp = await fetch("/salir_sesion", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: sessionId })
        });
        if (resp.ok) {
          const data = await resp.json();
          document.getElementById("contador-usuarios").textContent = data.usuarios_activos;
        }
      } catch (_) {}

      document.getElementById("mensaje").value = "";
      document.getElementById("clave-recibida").value = "";
      document.getElementById("texto-cifrado").value = "";
      document.getElementById("clave-archivo").value = "";
      document.getElementById("input-archivo").value = "";
      ultimoResultado = null;
      document.getElementById("btn-guardar-txt").disabled = true;
      document.getElementById("btn-guardar-pem").disabled = true;
      document.getElementById("consola").innerHTML =
        '<div class="consola-vacia">Sesión finalizada y limpiada. Recarga la página si deseas volver a entrar.</div>';
      document.getElementById("estado").textContent = "Sesión cerrada";
    }

    function escaparHTML(texto) {
      const div = document.createElement("div");
      div.textContent = String(texto);
      return div.innerHTML;
    }
  </script>
</body>
</html>
"""


# ==============================================================================
# SERVIDOR HTTP MULTIHILO (0.0.0.0 / NUBE)
# ==============================================================================

class ManejadorCifrado(BaseHTTPRequestHandler):
    """Atiende peticiones de texto, archivos, exportación y usuarios activos."""

    def _enviar_json(self, codigo: int, payload: dict) -> None:
        cuerpo = json.dumps(payload).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self) -> None:
        if self.path == "/":
            cuerpo = HTML_PAGINA.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
        else:
            self.send_error(404, "Ruta no encontrada")

    def do_POST(self) -> None:
        longitud = int(self.headers.get("Content-Length", 0))
        cuerpo_raw = self.rfile.read(longitud).decode("utf-8") if longitud else "{}"

        if self.path == "/ping":
            try:
                datos = json.loads(cuerpo_raw)
                total = registrar_ping(datos.get("session_id", ""))
                self._enviar_json(200, {"usuarios_activos": total})
            except Exception:
                self._enviar_json(200, {"usuarios_activos": 1})

        elif self.path == "/salir_sesion":
            try:
                datos = json.loads(cuerpo_raw)
                total = eliminar_sesion(datos.get("session_id", ""))
                self._enviar_json(200, {"usuarios_activos": total})
            except Exception:
                self._enviar_json(200, {"usuarios_activos": 0})

        elif self.path == "/procesar":
            try:
                datos = json.loads(cuerpo_raw)
                algoritmo = datos.get("algoritmo", "").strip().lower()
                modo = datos.get("modo", "cifrar").strip().lower()

                if modo == "cifrar":
                    mensaje = datos.get("mensaje", "")
                    if not mensaje.strip():
                        self._enviar_json(400, {"error": "El mensaje no puede estar vacío."})
                        return

                    clave_str, cifrado_bytes, nombre_alg = cifrar_bytes(
                        mensaje.encode("utf-8"), algoritmo
                    )
                    descifrado_bytes, _ = descifrar_bytes(cifrado_bytes, clave_str, algoritmo)

                    cifrado_texto = (
                        cifrado_bytes.decode("utf-8")
                        if algoritmo == "fernet"
                        else base64.b64encode(cifrado_bytes).decode("utf-8")
                    )

                    self._enviar_json(200, {
                        "algoritmo": algoritmo,
                        "nombre_algoritmo": nombre_alg,
                        "clave_secreta": clave_str,
                        "cantidad_caracteres": len(mensaje),
                        "mensaje_encriptado": cifrado_texto,
                        "mensaje_desencriptado": descifrado_bytes.decode("utf-8"),
                    })

                elif modo == "descifrar":
                    clave = datos.get("clave", "")
                    cifrado = datos.get("cifrado", "")
                    if not clave.strip() or not cifrado.strip():
                        self._enviar_json(400, {"error": "Falta la clave o el mensaje encriptado."})
                        return

                    cifrado_bytes = (
                        cifrado.strip().encode("utf-8")
                        if algoritmo == "fernet"
                        else base64.b64decode(cifrado.strip())
                    )
                    original_bytes, nombre_alg = descifrar_bytes(cifrado_bytes, clave, algoritmo)
                    texto = original_bytes.decode("utf-8")

                    self._enviar_json(200, {
                        "algoritmo": algoritmo,
                        "nombre_algoritmo": nombre_alg,
                        "clave_secreta": limpiar_clave_pem(clave),
                        "cantidad_caracteres": len(texto),
                        "mensaje_encriptado": cifrado.strip(),
                        "mensaje_desencriptado": texto,
                    })
                else:
                    self._enviar_json(400, {"error": "Modo no válido."})

            except (InvalidToken, ValueError, Exception) as exc:
                self._enviar_json(400, {
                    "error": f"No se pudo procesar. Verifica clave, variante/algoritmo y criptograma ({exc})."
                })

        elif self.path == "/procesar_archivo":
            try:
                datos = json.loads(cuerpo_raw)
                algoritmo = datos.get("algoritmo", "").strip().lower()
                submodo = datos.get("submodo", "cifrar").strip().lower()
                nombre_original = os.path.basename(datos.get("nombre_archivo", "archivo"))
                contenido_bytes = base64.b64decode(datos.get("contenido_b64", ""))

                if len(contenido_bytes) > LIMITE_ARCHIVO_BYTES:
                    self._enviar_json(400, {"error": "El archivo supera el límite de 10 MB."})
                    return

                if submodo == "cifrar":
                    clave_str, resultado_bytes, nombre_alg = cifrar_bytes(contenido_bytes, algoritmo)
                    nombre_salida = f"{nombre_original}.enc"
                elif submodo == "descifrar":
                    clave_str = datos.get("clave", "")
                    if not clave_str.strip():
                        self._enviar_json(400, {"error": "Falta la clave secreta."})
                        return
                    resultado_bytes, nombre_alg = descifrar_bytes(contenido_bytes, clave_str, algoritmo)
                    clave_str = limpiar_clave_pem(clave_str)
                    if nombre_original.endswith(".enc") and len(nombre_original) > 4:
                        nombre_salida = f"descifrado_{nombre_original[:-4]}"
                    else:
                        nombre_salida = f"descifrado_{nombre_original}"
                else:
                    self._enviar_json(400, {"error": "Submodo no válido."})
                    return

                self._enviar_json(200, {
                    "algoritmo": algoritmo,
                    "nombre_algoritmo": nombre_alg,
                    "clave_secreta": clave_str,
                    "nombre_salida": nombre_salida,
                    "tamano_bytes": len(resultado_bytes),
                    "archivo_b64": base64.b64encode(resultado_bytes).decode("utf-8"),
                })
            except (InvalidToken, ValueError, Exception) as exc:
                self._enviar_json(400, {
                    "error": f"No se pudo procesar el archivo. Verifica clave y algoritmo ({exc})."
                })

        elif self.path == "/guardar":
            try:
                solicitud = json.loads(cuerpo_raw)
                tipo = solicitud.get("tipo", "txt").lower()
                datos = solicitud.get("datos", {})
                algoritmo = datos.get("algoritmo", "aes-256-gcm")
                marca_tiempo = datetime.now().strftime("%Y%m%d_%H%M%S")

                os.makedirs(CARPETA_SALIDA, exist_ok=True)

                if tipo == "pem":
                    nombre_archivo = f"clave_{algoritmo}_{marca_tiempo}.pem"
                    contenido = formatear_pem(datos.get("clave_secreta", ""), algoritmo)
                else:
                    nombre_archivo = f"resultado_{algoritmo}_{marca_tiempo}.txt"
                    contenido = (
                        f"=== SISTEMA DE ENCRIPTACIÓN SIMÉTRICA ===\n"
                        f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                        f"Algoritmo: {datos.get('nombre_algoritmo', '')}\n"
                        f"Clave secreta: {datos.get('clave_secreta', '')}\n"
                        f"Tamaño / caracteres: {datos.get('cantidad_caracteres', 0)}\n"
                        f"Mensaje encriptado: {datos.get('mensaje_encriptado', '')}\n"
                        f"Mensaje desencriptado: {datos.get('mensaje_desencriptado', '')}\n"
                    )

                ruta_completa = os.path.join(CARPETA_SALIDA, nombre_archivo)
                with open(ruta_completa, "w", encoding="utf-8") as archivo:
                    archivo.write(contenido)

                self._enviar_json(200, {
                    "nombre_archivo": nombre_archivo,
                    "contenido": contenido,
                })
            except Exception as exc:
                self._enviar_json(500, {"error": f"No se pudo guardar: {exc}"})

        else:
            self.send_error(404, "Ruta no encontrada")

    def log_message(self, format: str, *args) -> None:
        return


def iniciar_servidor() -> None:
    """Inicia el servidor en 0.0.0.0 para acceso local, red LAN o nube."""
    servidor = ThreadingHTTPServer((HOST, PUERTO), ManejadorCifrado)
    ip_local = obtener_ip_local()

    print(f"Servidor escuchando en http://localhost:{PUERTO}")
    print(f"Acceso para otros usuarios en tu misma red: http://{ip_local}:{PUERTO}")
    print("Presiona Ctrl+C para detener el servidor.")

    if not ES_NUBE:
        threading.Timer(0.5, lambda: webbrowser.open(f"http://localhost:{PUERTO}")).start()

    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido por el usuario.")
    finally:
        servidor.server_close()


if __name__ == "__main__":
    iniciar_servidor()