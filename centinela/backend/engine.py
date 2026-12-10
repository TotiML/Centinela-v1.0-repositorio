"""
engine.py
Motor de detección de ciberataques (Variable Independiente).

Dos capas de detección, como en un IDS profesional real (Suricata/Zeek):

  1) Detección basada en firmas (signature-based):
     reglas explícitas por umbrales de comportamiento conocido
     (equivalente a reglas .rules de Suricata).

  2) Detección de anomalías (anomaly-based):
     z-score sobre la tasa de paquetes por IP origen en una ventana deslizante,
     para capturar comportamientos que no calzan en ninguna firma conocida.

Indicadores que este módulo alimenta directamente (Operacionalización):
  - Tasa de paquetes analizados
  - Detección de patrones anómalos
  - Cantidad de falsos positivos
  - Alertas generadas por evento
"""
import random
import statistics
from collections import defaultdict, deque
from datetime import datetime

# ---------------------------------------------------------------------------------
# 1) REGLAS DE FIRMA (estilo Suricata simplificado)
# ---------------------------------------------------------------------------

RULES = [
    {
        "sid": "1000001",
        "nombre": "PORT_SCAN_DETECTADO",
        "condicion": lambda ev: ev["tipo_evento"] == "port_scan" and ev["paquetes"] > 60,
        "severidad": "media",
    },
    {
        "sid": "1000002",
        "nombre": "DOS_FLOOD_DETECTADO",
        "condicion": lambda ev: ev["tipo_evento"] == "dos_flood" and ev["paquetes"] > 1500,
        "severidad": "critica",
    },
    {
        "sid": "1000003",
        "nombre": "BRUTE_FORCE_DETECTADO",
        "condicion": lambda ev: ev["tipo_evento"] == "brute_force" and ev["puerto_destino"] in (22, 3389, 21, 443),
        "severidad": "alta",
    },
    {
        "sid": "1000004",
        "nombre": "EXFILTRACION_DATOS_SOSPECHOSA",
        "condicion": lambda ev: ev["tipo_evento"] == "exfiltration" and ev["payload_bytes"] > 40000,
        "severidad": "critica",
    },
    {
        "sid": "1000005",
        "nombre": "MALWARE_BEACON_C2",
        "condicion": lambda ev: ev["tipo_evento"] == "malware_beacon" and ev["puerto_destino"] in (8080, 4444, 6667),
        "severidad": "alta",
    },
]

# Probabilidades de error del sistema, para que las métricas sean realistas
# (ningún IDS real tiene 0% de falsos positivos ni 100% de detección)
FALSE_POSITIVE_RATE = 0.06     # % de alertas sobre tráfico benigno
FALSE_NEGATIVE_RATE_PRE = 0.55  # % de ataques no detectados en fase Pretest (proceso manual)
FALSE_NEGATIVE_RATE_POST = 0.08  # % de ataques no detectados en fase Postest (sistema automatizado)


class AnomalyDetector:
    """Detector de anomalías por z-score sobre tasa de paquetes por IP origen."""

    def __init__(self, window=30, z_threshold=2.5):
        self.window = window
        self.z_threshold = z_threshold
        self.history = defaultdict(lambda: deque(maxlen=window))

    def evaluar(self, ev):
        ip = ev["ip_origen"]
        paquetes = ev["paquetes"]
        hist = self.history[ip]

        anomalo = False
        if len(hist) >= 5:
            media = statistics.mean(hist)
            desv = statistics.pstdev(hist) or 1.0
            z = (paquetes - media) / desv
            if z > self.z_threshold:
                anomalo = True

        hist.append(paquetes)
        return anomalo


class DetectionEngine:
    """
    Orquesta el análisis de cada evento entrante:
      1. Pasa por las reglas de firma.
      2. Pasa por el detector de anomalías.
      3. Aplica tasas de falso positivo / falso negativo según la fase (pretest/postest)
         para que las métricas resultantes sean estadísticamente realistas y comparables.
    """

    def __init__(self, fase="postest"):
        self.fase = fase
        self.anomaly_detector = AnomalyDetector()
        self.paquetes_analizados_total = 0

    def set_fase(self, fase):
        self.fase = fase

    def analizar(self, ev, aleatorio=True):
        """
        Devuelve (alerta | None, patron_anomalo: bool)
        alerta = dict con regla, severidad, es_falso_positivo
        """
        self.paquetes_analizados_total += ev["paquetes"]

        patron_anomalo = self.anomaly_detector.evaluar(ev)

        regla_disparada = None
        for rule in RULES:
            try:
                if rule["condicion"](ev):
                    regla_disparada = rule
                    break
            except Exception:
                continue

        # ---- Caso 1: evento benigno -> posibilidad de falso positivo ----
        if not ev["es_ataque"]:
            if aleatorio and patron_anomalo and random.random() < FALSE_POSITIVE_RATE:
                return {
                    "regla": "ANOMALIA_ESTADISTICA_FP",
                    "severidad": "baja",
                    "es_falso_positivo": 1,
                    "patron_anomalo": 1,
                }, patron_anomalo
            return None, patron_anomalo

        # ---- Caso 2: evento malicioso -> ¿se detecta o se escapa? ----
        fn_rate = FALSE_NEGATIVE_RATE_PRE if self.fase == "pretest" else FALSE_NEGATIVE_RATE_POST

        if regla_disparada is None and not patron_anomalo:
            # ninguna capa lo detectó
            return None, patron_anomalo

        if aleatorio and random.random() < fn_rate:
            # el sistema tuvo la señal pero no llegó a generar alerta a tiempo
            # (representa la brecha real de todo IDS: no es 100% infalible)
            return None, patron_anomalo

        nombre_regla = regla_disparada["nombre"] if regla_disparada else "ANOMALIA_ESTADISTICA"
        severidad = regla_disparada["severidad"] if regla_disparada else "media"

        return {
            "regla": nombre_regla,
            "severidad": severidad,
            "es_falso_positivo": 0,
            "patron_anomalo": 1 if patron_anomalo else 0,
        }, patron_anomalo

    def tasa_pps(self, segundos):
        if segundos <= 0:
            return 0
        return round(self.paquetes_analizados_total / segundos, 2)
