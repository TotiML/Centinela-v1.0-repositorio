# -*- coding: utf-8 -*-
"""Cliente del laboratorio: envía a Centinela un evento con la hora REAL de inicio del ataque (UTC) y,
opcionalmente, registra el bloqueo. No ejecuta ataques; solo registra metadatos de eventos del laboratorio.
Uso: python scripts/lab_registrar_evento.py --tipo port_scan --paquetes 120 [--bloquear]"""
import argparse, json, urllib.request, http.cookiejar
from datetime import datetime, timezone

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://localhost:5000")
ap.add_argument("--usuario", default="analista"); ap.add_argument("--clave", default="analista123")
ap.add_argument("--tipo", required=True); ap.add_argument("--paquetes", type=int, default=100)
ap.add_argument("--puerto", type=int, default=22); ap.add_argument("--ip-origen", default="10.10.0.5")
ap.add_argument("--inicio", help="ISO 8601 UTC del inicio del ataque (por defecto: ahora)")
ap.add_argument("--bloquear", action="store_true")
a = ap.parse_args()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def post(path, data=None):
    r = urllib.request.Request(a.url + path, json.dumps(data or {}).encode(), {"Content-Type": "application/json"})
    return json.load(op.open(r))
post("/api/login", {"username": a.usuario, "password": a.clave})
inicio = a.inicio or datetime.now(timezone.utc).isoformat()
r = post("/api/lab/evento", {"tipo_evento": a.tipo, "paquetes": a.paquetes, "puerto_destino": a.puerto,
                             "ip_origen": a.ip_origen, "timestamp_ataque": inicio})
print(r)
if a.bloquear and r.get("incidente_id"):
    print(post(f"/api/lab/incidente/{r['incidente_id']}/bloquear"))
