# -*- coding: utf-8 -*-
"""Pruebas automatizadas de Centinela (CP-01 a CP-18). Ejecutar: python -m unittest discover -s tests -t . -v"""
import os, tempfile, unittest
from datetime import datetime, timedelta
from backend import database as db
db.DB_PATH = os.path.join(tempfile.mkdtemp(), "test.db")
from backend import app as appmod
from backend import incident_manager as im
from backend.engine import RULES, DetectionEngine

def login(c, u="analista", p="analista123"):
    return c.post("/api/login", json={"username": u, "password": p})

def ev_ataque(tipo="port_scan", paquetes=120, minutos=3):
    return {"tipo_evento": tipo, "paquetes": paquetes, "puerto_destino": 22, "payload_bytes": 40,
            "ip_origen": "10.0.0.5", "ip_destino": "10.0.0.9",
            "timestamp_ataque": (datetime.utcnow() - timedelta(minutes=minutos)).isoformat()}

class Base(unittest.TestCase):
    def setUp(self):
        db.init_db(reset=True)
        appmod.STATE.update(session_id=None, running=False, log=[], start_time=None)
        self.c = appmod.app.test_client()

class TestMotor(unittest.TestCase):
    def test_cp01_regla_port_scan(self):
        ev = {"tipo_evento": "port_scan", "paquetes": 100, "puerto_destino": 22, "payload_bytes": 10}
        self.assertTrue(any(r["sid"] == "1000001" and r["condicion"](ev) for r in RULES))
    def test_cp02_regla_dos(self):
        ev = {"tipo_evento": "dos_flood", "paquetes": 5000, "puerto_destino": 80, "payload_bytes": 10}
        self.assertTrue(any(r["sid"] == "1000002" and r["condicion"](ev) for r in RULES))
    def test_cp03_benigno_sin_alerta_determinista(self):
        e = DetectionEngine("postest")
        ev = {"tipo_evento": "benigno", "es_ataque": 0, "paquetes": 10, "puerto_destino": 443,
              "payload_bytes": 200, "ip_origen": "10.0.0.7"}
        alerta, _ = e.analizar(ev, aleatorio=False)
        self.assertIsNone(alerta)

class TestIncidentes(unittest.TestCase):
    def test_cp04_rangos_por_fase(self):
        for _ in range(50):
            pre = im.procesar_incidente("pretest", datetime.utcnow().isoformat())
            post = im.procesar_incidente("postest", datetime.utcnow().isoformat())
            self.assertTrue(8 <= pre["tiempo_deteccion_min"] <= 45)
            self.assertTrue(0.2 <= post["tiempo_deteccion_min"] <= 4)
    def test_cp05_oportuno_coherente(self):
        for _ in range(50):
            r = im.procesar_incidente("pretest", datetime.utcnow().isoformat())
            self.assertEqual(r["identificado_oportunamente"], 1 if r["tiempo_deteccion_min"] <= 15 else 0)

class TestBD(Base):
    def test_cp06_tablas(self):
        t = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"sessions", "eventos", "alertas", "incidentes"} <= t)

class TestSeguridad(Base):
    def test_cp07_api_sin_sesion_401(self):
        self.assertEqual(self.c.get("/api/status").status_code, 401)
    def test_cp08_login(self):
        self.assertEqual(login(self.c).status_code, 200)
        c2 = appmod.app.test_client()
        self.assertEqual(login(c2, "analista", "mala").status_code, 401)
    def test_cp09_jefe_no_controla(self):
        login(self.c, "jefe", "jefe123")
        self.assertEqual(self.c.post("/api/start", json={"fase": "postest"}).status_code, 403)
    def test_cp16_jefe_consulta(self):
        login(self.c, "jefe", "jefe123")
        self.assertEqual(self.c.get("/api/incidentes").status_code, 200)
    def test_cp18_auditoria(self):
        login(self.c)
        r = self.c.get("/api/auditoria")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(any(a["accion"] == "login" for a in r.get_json()))

class TestAPI(Base):
    def test_cp10_fase_invalida(self):
        login(self.c)
        self.assertEqual(self.c.post("/api/set_fase", json={"fase": "x"}).status_code, 400)
    def test_cp11_config_acotada(self):
        login(self.c)
        self.c.post("/api/config", json={"speed": 999, "events_per_tick": 9999, "attack_ratio": 5})
        s = appmod.public_state()
        self.assertTrue(s["speed"] <= 10 and s["events_per_tick"] <= 50 and s["attack_ratio"] <= 1)
    def test_cp15_export(self):
        login(self.c)
        self.c.post("/api/lab/evento", json=ev_ataque())
        r = self.c.get("/api/export/postest.csv")
        self.assertEqual(r.status_code, 200)
        self.assertIn("csv", r.mimetype)
        self.assertEqual(appmod.app.test_client().get("/api/export/postest.csv").status_code, 401)
    def test_cp17_comparativo(self):
        login(self.c)
        self.c.post("/api/lab/evento", json=ev_ataque())
        d = self.c.get("/api/comparativo").get_json()
        self.assertTrue("pretest" in d and "postest" in d)

class TestLab(Base):
    def test_cp12_evento_lab_mide_tiempo_real(self):
        login(self.c)
        r = self.c.post("/api/lab/evento", json=ev_ataque(minutos=3))
        self.assertEqual(r.status_code, 201)
        d = r.get_json()
        self.assertTrue(d["alerta"])
        self.assertAlmostEqual(d["tiempo_deteccion_min"], 3, delta=0.2)
    def test_cp13_evento_invalido(self):
        login(self.c)
        self.assertEqual(self.c.post("/api/lab/evento", json=dict(ev_ataque(), tipo_evento="otro")).status_code, 400)
    def test_cp14_bloqueo_unico_rn04(self):
        login(self.c)
        d = self.c.post("/api/lab/evento", json=ev_ataque()).get_json()
        iid = d["incidente_id"]
        r1 = self.c.post(f"/api/lab/incidente/{iid}/bloquear")
        self.assertEqual(r1.status_code, 200)
        self.assertGreaterEqual(r1.get_json()["tiempo_atencion_min"], 0)
        self.assertEqual(self.c.post(f"/api/lab/incidente/{iid}/bloquear").status_code, 409)

if __name__ == "__main__":
    unittest.main()
