"""
database.py
Capa de persistencia (SQLite) del Sistema de Detección de Ciberataques.

El esquema refleja directamente la Operacionalización de Variables de la tesis:

  VI: Sistema de detección de ciberataques
      - Monitoreo y detección: tasa de paquetes, patrones anómalos
      - Gestión de alertas: falsos positivos, alertas por evento

  VD: Tiempo de respuesta a incidentes
      - Detección del incidente: tiempo ataque -> alerta, oportunidad
      - Atención del incidente: tiempo alerta -> bloqueo, operaciones interrumpidas
"""
import sqlite3
import os
import threading
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "ids_sistema.db")
DB_PATH = os.path.abspath(DB_PATH)

_lock = threading.Lock()


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db(reset=False):
    if reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = get_connection()
    cur = conn.cursor()

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fase TEXT NOT NULL,                 -- 'pretest' | 'postest'
        started_at TEXT NOT NULL,
        ended_at TEXT,
        activo INTEGER DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS eventos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER NOT NULL,
        fase TEXT NOT NULL,                 -- 'pretest' | 'postest'
        codigo TEXT NOT NULL,               -- N.° de incidente correlativo
        timestamp_ataque TEXT NOT NULL,
        tipo_evento TEXT NOT NULL,          -- port_scan, dos_flood, brute_force, exfiltration, malware_beacon, benigno
        es_ataque INTEGER NOT NULL,         -- 1 = malicioso, 0 = benigno
        ip_origen TEXT,
        ip_destino TEXT,
        puerto_destino INTEGER,
        protocolo TEXT,
        area_afectada TEXT,
        paquetes INTEGER,
        payload_bytes INTEGER,
        FOREIGN KEY (session_id) REFERENCES sessions(id)
    );

    CREATE TABLE IF NOT EXISTS alertas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evento_id INTEGER NOT NULL,
        session_id INTEGER NOT NULL,
        fase TEXT NOT NULL,
        timestamp_alerta TEXT NOT NULL,
        regla TEXT NOT NULL,                -- nombre de la regla/firma que disparó
        severidad TEXT NOT NULL,            -- baja, media, alta, critica
        es_falso_positivo INTEGER DEFAULT 0,
        patron_anomalo INTEGER DEFAULT 0,   -- 1 si detectado por motor de anomalías (no firma)
        FOREIGN KEY (evento_id) REFERENCES eventos(id)
    );

    CREATE TABLE IF NOT EXISTS incidentes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evento_id INTEGER NOT NULL,
        alerta_id INTEGER,
        session_id INTEGER NOT NULL,
        fase TEXT NOT NULL,
        codigo TEXT NOT NULL,
        timestamp_ataque TEXT NOT NULL,
        timestamp_alerta TEXT,
        timestamp_bloqueo TEXT,
        tiempo_deteccion_min REAL,          -- alerta - ataque
        tiempo_atencion_min REAL,           -- bloqueo - alerta
        identificado_oportunamente INTEGER, -- 1/0 respecto a umbral institucional
        operaciones_interrumpidas INTEGER DEFAULT 0,
        estado TEXT DEFAULT 'abierto',      -- abierto, bloqueado, ignorado
        FOREIGN KEY (evento_id) REFERENCES eventos(id)
    );

    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        rol TEXT NOT NULL                   -- 'analista' | 'jefe'
    );

    CREATE TABLE IF NOT EXISTS auditoria (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        usuario TEXT,
        accion TEXT NOT NULL,
        detalle TEXT
    );

    CREATE TABLE IF NOT EXISTS metricas_ventana (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER NOT NULL,
        fase TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        paquetes_analizados INTEGER,
        tasa_pps REAL
    );
    """)
    conn.commit()
    conn.close()
    seed_users()


def execute(query, params=()):
    with _lock:
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(query, params)
        conn.commit()
        last_id = cur.lastrowid
        conn.close()
        return last_id


def query(query_str, params=()):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(query_str, params)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def query_one(query_str, params=()):
    rows = query(query_str, params)
    return rows[0] if rows else None


def seed_users():
    """Crea los usuarios iniciales (cambiar las claves con variables de entorno)."""
    from werkzeug.security import generate_password_hash
    for u, rol, env, default in (("analista", "analista", "CENTINELA_PASS_ANALISTA", "analista123"),
                                 ("jefe", "jefe", "CENTINELA_PASS_JEFE", "jefe123")):
        if not query_one("SELECT id FROM usuarios WHERE username=?", (u,)):
            execute("INSERT INTO usuarios (username, password_hash, rol) VALUES (?,?,?)",
                    (u, generate_password_hash(os.environ.get(env, default)), rol))


def audit(usuario, accion, detalle=""):
    execute("INSERT INTO auditoria (ts, usuario, accion, detalle) VALUES (?,?,?,?)",
            (datetime.utcnow().isoformat(), usuario, accion, detalle))
