"""
app.py
Sistema de Detección de Ciberataques - Servidor principal (entorno simulado)

Tesis: "Efecto de un sistema de detección de ciberataques en el tiempo de
respuesta a incidentes de una cooperativa financiera, Huánuco, 2026"

Ejecutar:
    cd ids-sistema
    pip install -r requirements.txt
    python -m backend.app

Luego abrir: http://localhost:5000
"""
import csv
import functools
import uuid
import io
import os
import sys
import threading
import time
from datetime import datetime

from flask import Flask, jsonify, render_template, request, send_file, Response, session, redirect
from werkzeug.security import check_password_hash
from datetime import timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend import database as db
from backend import metrics
from backend.simulator import TrafficSimulator
from backend.engine import DetectionEngine
from backend import incident_manager

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "frontend", "templates"),
    static_folder=os.path.join(BASE_DIR, "frontend", "static"),
)

# ---------------------------------------------------------------------------------
# ESTADO GLOBAL DE LA SIMULACIÓN
# ---------------------------------------------------------------------------------

app.secret_key = os.environ.get("CENTINELA_SECRET", "dev-secret-cambiar-en-produccion")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def require(*roles):
    """Exige sesión iniciada y, opcionalmente, uno de los roles indicados (RN-02)."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **k):
            if not session.get("user"):
                return jsonify({"ok": False, "error": "no autenticado"}), 401
            if roles and session.get("rol") not in roles:
                return jsonify({"ok": False, "error": "permiso denegado"}), 403
            if request.method == "POST":
                db.audit(session["user"], request.path)
            return fn(*a, **k)
        return wrapper
    return deco


@app.errorhandler(ValueError)
def _bad_value(e):
    return jsonify({"ok": False, "error": "valor inválido"}), 400


STATE = {
    "running": False,
    "fase": "postest",
    "session_id": None,
    "start_time": None,
    "speed": 1.0,          # multiplicador de velocidad de la simulación
    "events_per_tick": 8,
    "attack_ratio": 0.18,
    "log": [],             # últimos eventos para el feed en vivo
}

engine = DetectionEngine(fase="postest")
simulator = TrafficSimulator(events_per_tick=STATE["events_per_tick"], attack_ratio=STATE["attack_ratio"])
_thread = None
_stop_flag = threading.Event()

MAX_LOG = 60


def _push_log(entry):
    STATE["log"].insert(0, entry)
    if len(STATE["log"]) > MAX_LOG:
        STATE["log"].pop()


def simulation_loop():
    while not _stop_flag.is_set():
        if STATE["running"]:
            eventos = simulator.tick()
            for ev in eventos:
                evento_id = db.execute(
                    """INSERT INTO eventos (session_id, fase, codigo, timestamp_ataque, tipo_evento,
                        es_ataque, ip_origen, ip_destino, puerto_destino, protocolo, area_afectada,
                        paquetes, payload_bytes)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        STATE["session_id"], STATE["fase"], ev["codigo"], ev["timestamp_ataque"],
                        ev["tipo_evento"], ev["es_ataque"], ev["ip_origen"], ev["ip_destino"],
                        ev["puerto_destino"], ev["protocolo"], ev["area_afectada"],
                        ev["paquetes"], ev["payload_bytes"],
                    ),
                )

                alerta, patron_anomalo = engine.analizar(ev)
                log_entry = {
                    "codigo": ev["codigo"],
                    "timestamp": ev["timestamp_ataque"],
                    "tipo_evento": ev["tipo_evento"],
                    "es_ataque": ev["es_ataque"],
                    "ip_origen": ev["ip_origen"],
                    "area_afectada": ev["area_afectada"],
                    "alerta": None,
                }

                if alerta:
                    alerta_id = db.execute(
                        """INSERT INTO alertas (evento_id, session_id, fase, timestamp_alerta, regla,
                            severidad, es_falso_positivo, patron_anomalo)
                           VALUES (?,?,?,?,?,?,?,?)""",
                        (
                            evento_id, STATE["session_id"], STATE["fase"], datetime.utcnow().isoformat(),
                            alerta["regla"], alerta["severidad"], alerta["es_falso_positivo"],
                            alerta["patron_anomalo"],
                        ),
                    )
                    log_entry["alerta"] = alerta["regla"]
                    log_entry["severidad"] = alerta["severidad"]
                    log_entry["falso_positivo"] = bool(alerta["es_falso_positivo"])

                    # si es un ataque real confirmado (no falso positivo), abrir incidente
                    if ev["es_ataque"] and not alerta["es_falso_positivo"]:
                        datos_incidente = incident_manager.procesar_incidente(STATE["fase"], ev["timestamp_ataque"])
                        db.execute(
                            """INSERT INTO incidentes (evento_id, alerta_id, session_id, fase, codigo,
                                timestamp_ataque, timestamp_alerta, timestamp_bloqueo, tiempo_deteccion_min,
                                tiempo_atencion_min, identificado_oportunamente, operaciones_interrumpidas, estado)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (
                                evento_id, alerta_id, STATE["session_id"], STATE["fase"], ev["codigo"],
                                ev["timestamp_ataque"], datos_incidente["timestamp_alerta"],
                                datos_incidente["timestamp_bloqueo"], datos_incidente["tiempo_deteccion_min"],
                                datos_incidente["tiempo_atencion_min"], datos_incidente["identificado_oportunamente"],
                                datos_incidente["operaciones_interrumpidas"], datos_incidente["estado"],
                            ),
                        )
                        log_entry["incidente"] = True
                        log_entry["tiempo_deteccion_min"] = datos_incidente["tiempo_deteccion_min"]
                        log_entry["tiempo_atencion_min"] = datos_incidente["tiempo_atencion_min"]

                _push_log(log_entry)

        time.sleep(max(0.2, 1.0 / STATE["speed"]))


# ---------------------------------------------------------------------------------------------
# RUTAS DE PÁGINA
# ---------------------------------------------------------------------------------------------------------------------------------

@app.route("/")
def index():
    if not session.get("user"):
        return redirect("/login")
    return render_template("index.html")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# API: CONTROL DE SIMULACIÓN
# ---------------------------------------------------------------------------------------------------------------------------------

@app.route("/api/start", methods=["POST"])
@require("analista")
def api_start():
    body = request.get_json(force=True, silent=True) or {}
    fase = body.get("fase", "postest")
    reset = body.get("reset", False)
    if fase not in ("pretest", "postest"):
        return jsonify({"ok": False, "error": "fase inválida"}), 400

    if reset or STATE["session_id"] is None:
        sid = db.execute(
            "INSERT INTO sessions (fase, started_at) VALUES (?, ?)",
            (fase, datetime.utcnow().isoformat()),
        )
        STATE["session_id"] = sid
        STATE["log"] = []

    STATE["fase"] = fase
    engine.set_fase(fase)
    STATE["running"] = True
    STATE["start_time"] = STATE["start_time"] or time.time()
    return jsonify({"ok": True, "state": public_state()})


@app.route("/api/pause", methods=["POST"])
@require("analista")
def api_pause():
    STATE["running"] = False
    return jsonify({"ok": True, "state": public_state()})


@app.route("/api/set_fase", methods=["POST"])
@require("analista")
def api_set_fase():
    body = request.get_json(force=True, silent=True) or {}
    fase = body.get("fase")
    if fase not in ("pretest", "postest"):
        return jsonify({"ok": False, "error": "fase inválida"}), 400
    STATE["fase"] = fase
    engine.set_fase(fase)
    return jsonify({"ok": True, "state": public_state()})


@app.route("/api/config", methods=["POST"])
@require("analista")
def api_config():
    body = request.get_json(force=True, silent=True) or {}
    if "speed" in body:
        STATE["speed"] = min(10.0, max(0.2, float(body["speed"])))
    if "events_per_tick" in body:
        STATE["events_per_tick"] = min(50, max(1, int(body["events_per_tick"])))
        simulator.events_per_tick = STATE["events_per_tick"]
    if "attack_ratio" in body:
        STATE["attack_ratio"] = min(1.0, max(0.0, float(body["attack_ratio"])))
        simulator.attack_ratio = STATE["attack_ratio"]
    return jsonify({"ok": True, "state": public_state()})


@app.route("/api/reset_db", methods=["POST"])
@require("analista")
def api_reset_db():
    STATE["running"] = False
    db.init_db(reset=True)
    STATE["session_id"] = None
    STATE["log"] = []
    STATE["start_time"] = None
    return jsonify({"ok": True})


def public_state():
    return {
        "running": STATE["running"],
        "fase": STATE["fase"],
        "session_id": STATE["session_id"],
        "speed": STATE["speed"],
        "events_per_tick": STATE["events_per_tick"],
        "attack_ratio": STATE["attack_ratio"],
    }


# ---------------------------------------------------------------------------------------------------------------------------------------------------
# API: DATOS EN VIVO Y MÉTRICAS
# ---------------------------------------------------------------------------------------------------------------------------------

@app.route("/api/status")
@require()
def api_status():
    if not STATE["session_id"]:
        return jsonify({"state": public_state(), "metrics": None, "log": []})
    resumen = metrics.resumen_fase(STATE["session_id"], STATE["fase"])
    return jsonify({"state": public_state(), "metrics": resumen, "log": STATE["log"][:25]})


@app.route("/api/comparativo")
@require()
def api_comparativo():
    if not STATE["session_id"]:
        return jsonify({"pretest": None, "postest": None})
    return jsonify(metrics.comparativo(STATE["session_id"]))


@app.route("/api/serie/<fase>")
@require()
def api_serie(fase):
    if not STATE["session_id"]:
        return jsonify([])
    return jsonify(metrics.serie_temporal(STATE["session_id"], fase))


@app.route("/api/incidentes")
@require()
def api_incidentes():
    if not STATE["session_id"]:
        return jsonify([])
    fase = request.args.get("fase", STATE["fase"])
    rows = db.query(
        """SELECT i.*, e.tipo_evento, e.ip_origen, e.ip_destino, e.area_afectada
           FROM incidentes i JOIN eventos e ON e.id = i.evento_id
           WHERE i.session_id=? AND i.fase=? ORDER BY i.id DESC LIMIT 200""",
        (STATE["session_id"], fase),
    )
    return jsonify(rows)


# ---------------------------------------------------------------------------------------------------------------------------------------------
# API: EXPORTAR DATOS (compatible con el instrumento "Ficha de registro")
# ---------------------------------------------------------------------------------------------------------------------------------

@app.route("/api/export/<fase>.csv")
@require()
def export_csv(fase):
    if not STATE["session_id"]:
        return "Sin datos", 404

    rows = db.query(
        """SELECT i.codigo, i.fase, e.tipo_evento, e.area_afectada,
                  i.timestamp_ataque, i.timestamp_alerta, i.timestamp_bloqueo,
                  i.tiempo_deteccion_min, i.tiempo_atencion_min,
                  i.identificado_oportunamente, i.operaciones_interrumpidas
           FROM incidentes i JOIN eventos e ON e.id = i.evento_id
           WHERE i.session_id=? AND i.fase=? ORDER BY i.id ASC""",
        (STATE["session_id"], fase),
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "N° Incidente", "Fase", "Tipo de evento", "Área afectada",
        "Fecha/hora ataque", "Fecha/hora alerta", "Fecha/hora bloqueo",
        "Tiempo detección (min)", "Tiempo atención (min)",
        "Identificado oportunamente", "Operaciones interrumpidas",
    ])
    for r in rows:
        writer.writerow([
            r["codigo"], r["fase"], r["tipo_evento"], r["area_afectada"],
            r["timestamp_ataque"], r["timestamp_alerta"], r["timestamp_bloqueo"],
            r["tiempo_deteccion_min"], r["tiempo_atencion_min"],
            "Sí" if r["identificado_oportunamente"] else "No",
            "Sí" if r["operaciones_interrumpidas"] else "No",
        ])

    mem = io.BytesIO(output.getvalue().encode("utf-8-sig"))
    return send_file(
        mem, mimetype="text/csv", as_attachment=True,
        download_name=f"ficha_registro_{fase}.csv",
    )


# ---------------------------------------------------------------------------------------------
# AUTENTICACIÓN, AUDITORÍA Y MODO LABORATORIO (tiempos medidos con reloj real)
# ---------------------------------------------------------------------------------------------

@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/api/login", methods=["POST"])
def api_login():
    body = request.get_json(force=True, silent=True) or {}
    user = str(body.get("username", ""))
    u = db.query_one("SELECT * FROM usuarios WHERE username=?", (user,))
    if not u or not check_password_hash(u["password_hash"], str(body.get("password", ""))):
        db.audit(user, "login_fallido")
        return jsonify({"ok": False, "error": "credenciales inválidas"}), 401
    session.clear()
    session["user"], session["rol"] = u["username"], u["rol"]
    db.audit(u["username"], "login")
    return jsonify({"ok": True, "rol": u["rol"]})


@app.route("/logout")
def logout():
    db.audit(session.get("user", "?"), "logout")
    session.clear()
    return redirect("/login")


@app.route("/api/me")
@require()
def api_me():
    return jsonify({"usuario": session["user"], "rol": session["rol"]})


@app.route("/api/auditoria")
@require()
def api_auditoria():
    return jsonify(db.query("SELECT * FROM auditoria ORDER BY id DESC LIMIT 200"))


TIPOS_LAB = ("port_scan", "dos_flood", "brute_force", "exfiltration", "malware_beacon", "benigno")


def _ensure_session():
    if not STATE["session_id"]:
        STATE["session_id"] = db.execute("INSERT INTO sessions (fase, started_at) VALUES (?, ?)",
                                         (STATE["fase"], datetime.utcnow().isoformat()))
    return STATE["session_id"]


@app.route("/api/lab/evento", methods=["POST"])
@require("analista")
def api_lab_evento():
    """Recibe un evento del laboratorio (p. ej. del script de ataque). La hora de la alerta es la hora real
    del sistema; el tiempo de detección = hora de alerta - timestamp_ataque (UTC, ISO 8601)."""
    b = request.get_json(force=True, silent=True) or {}
    tipo = b.get("tipo_evento")
    if tipo not in TIPOS_LAB:
        return jsonify({"ok": False, "error": "tipo_evento inválido"}), 400
    try:
        paquetes, puerto, payload = int(b.get("paquetes", 1)), int(b.get("puerto_destino", 0)), int(b.get("payload_bytes", 0))
        t_ataque = datetime.fromisoformat(b["timestamp_ataque"]) if b.get("timestamp_ataque") else datetime.utcnow()
        if t_ataque.tzinfo:
            t_ataque = t_ataque.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "datos inválidos"}), 400
    now = datetime.utcnow()
    if min(paquetes, puerto, payload) < 0 or t_ataque > now:
        return jsonify({"ok": False, "error": "valores fuera de rango"}), 400
    sid, fase = _ensure_session(), STATE["fase"]
    ev = {"codigo": "LAB-" + uuid.uuid4().hex[:6], "tipo_evento": tipo, "es_ataque": 0 if tipo == "benigno" else 1,
          "ip_origen": str(b.get("ip_origen", "0.0.0.0"))[:45], "ip_destino": str(b.get("ip_destino", "0.0.0.0"))[:45],
          "puerto_destino": puerto, "protocolo": str(b.get("protocolo", "TCP"))[:10],
          "area_afectada": str(b.get("area_afectada", "Laboratorio"))[:60], "paquetes": paquetes, "payload_bytes": payload}
    evento_id = db.execute(
        """INSERT INTO eventos (session_id, fase, codigo, timestamp_ataque, tipo_evento, es_ataque, ip_origen, ip_destino,
           puerto_destino, protocolo, area_afectada, paquetes, payload_bytes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (sid, fase, ev["codigo"], t_ataque.isoformat(), tipo, ev["es_ataque"], ev["ip_origen"], ev["ip_destino"],
         puerto, ev["protocolo"], ev["area_afectada"], paquetes, payload))
    alerta, _ = engine.analizar(ev, aleatorio=False)
    resp = {"ok": True, "evento_id": evento_id, "codigo": ev["codigo"], "alerta": bool(alerta)}
    if alerta:
        alerta_id = db.execute(
            """INSERT INTO alertas (evento_id, session_id, fase, timestamp_alerta, regla, severidad, es_falso_positivo, patron_anomalo)
               VALUES (?,?,?,?,?,?,?,?)""",
            (evento_id, sid, fase, now.isoformat(), alerta["regla"], alerta["severidad"], 0, alerta["patron_anomalo"]))
        resp["alerta_id"] = alerta_id
        det = round((now - t_ataque).total_seconds() / 60, 3)
        inc_id = db.execute(
            """INSERT INTO incidentes (evento_id, alerta_id, session_id, fase, codigo, timestamp_ataque, timestamp_alerta,
               tiempo_deteccion_min, identificado_oportunamente, operaciones_interrumpidas, estado) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (evento_id, alerta_id, sid, fase, ev["codigo"], t_ataque.isoformat(), now.isoformat(), det,
             1 if det <= incident_manager.UMBRAL_OPORTUNIDAD_MIN else 0, 0, "abierto"))
        resp.update(incidente_id=inc_id, tiempo_deteccion_min=det)
    db.audit(session["user"], "lab_evento", ev["codigo"])
    return jsonify(resp), 201


@app.route("/api/lab/incidente/<int:iid>/bloquear", methods=["POST"])
@require("analista")
def api_lab_bloquear(iid):
    i = db.query_one("SELECT * FROM incidentes WHERE id=?", (iid,))
    if not i:
        return jsonify({"ok": False, "error": "incidente no existe"}), 404
    if i["estado"] != "abierto":
        return jsonify({"ok": False, "error": "incidente ya cerrado; los tiempos no se editan (RN-04)"}), 409
    now = datetime.utcnow()
    at = round((now - datetime.fromisoformat(i["timestamp_alerta"])).total_seconds() / 60, 3)
    db.execute("UPDATE incidentes SET timestamp_bloqueo=?, tiempo_atencion_min=?, estado='bloqueado' WHERE id=?",
               (now.isoformat(), at, iid))
    return jsonify({"ok": True, "tiempo_atencion_min": at})


def start_background_thread():
    global _thread
    if _thread is None:
        _thread = threading.Thread(target=simulation_loop, daemon=True)
        _thread.start()


if __name__ == "__main__":
    db.init_db(reset=False)
    start_background_thread()
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
