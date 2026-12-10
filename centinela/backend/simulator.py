"""
simulator.py
Generador de tráfico de red sintético para el entorno simulado.

Produce eventos benignos y 5 tipos de ataque comunes en una entidad financiera:
  - port_scan        : escaneo de puertos (reconocimiento)
  - dos_flood        : inundación de paquetes (denegación de servicio)
  - brute_force      : fuerza bruta contra servicios de autenticación
  - exfiltration     : posible exfiltración de datos (transferencia anómala saliente)
  - malware_beacon   : comunicación periódica sospechosa (C2 beacon)

Cada evento generado imita la estructura de un registro de NetFlow/paquete real,
suficiente para que el motor de detección (engine.py) lo analice con reglas
tipo Suricata y con el detector de anomalías estadístico.
"""
import random
import time
import uuid
from datetime import datetime

AREAS = ["Core Bancario", "Servidor Web", "VPN Corporativa", "Base de Datos Clientes",
         "Servidor de Correo", "Switch Core", "Firewall Perimetral"]

INTERNAL_SUBNET = "10.20.{}.{}"
EXTERNAL_IPS = [f"185.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
                for _ in range(40)]

ATTACK_TYPES = ["port_scan", "dos_flood", "brute_force", "exfiltration", "malware_beacon"]

# Probabilidad base de que un evento generado sea un ataque
DEFAULT_ATTACK_RATIO = 0.18


def _rand_internal_ip():
    return INTERNAL_SUBNET.format(random.randint(1, 20), random.randint(2, 254))


def _rand_external_ip():
    return random.choice(EXTERNAL_IPS)


def _now_iso():
    return datetime.utcnow().isoformat()


def generar_evento_benigno():
    return {
        "codigo": str(uuid.uuid4())[:8],
        "timestamp_ataque": _now_iso(),
        "tipo_evento": "benigno",
        "es_ataque": 0,
        "ip_origen": _rand_internal_ip(),
        "ip_destino": _rand_external_ip() if random.random() < 0.5 else _rand_internal_ip(),
        "puerto_destino": random.choice([443, 80, 22, 3306, 5432, 25]),
        "protocolo": random.choice(["TCP", "UDP", "HTTPS"]),
        "area_afectada": random.choice(AREAS),
        "paquetes": random.randint(1, 40),
        "payload_bytes": random.randint(64, 1500),
    }


def generar_evento_ataque(tipo=None):
    tipo = tipo or random.choice(ATTACK_TYPES)
    base = {
        "codigo": str(uuid.uuid4())[:8],
        "timestamp_ataque": _now_iso(),
        "tipo_evento": tipo,
        "es_ataque": 1,
        "area_afectada": random.choice(AREAS),
    }

    if tipo == "port_scan":
        base.update({
            "ip_origen": _rand_external_ip(),
            "ip_destino": _rand_internal_ip(),
            "puerto_destino": random.randint(1, 65535),
            "protocolo": "TCP",
            "paquetes": random.randint(80, 400),   # muchos puertos distintos en poco tiempo
            "payload_bytes": random.randint(0, 64),
        })
    elif tipo == "dos_flood":
        base.update({
            "ip_origen": _rand_external_ip(),
            "ip_destino": _rand_internal_ip(),
            "puerto_destino": random.choice([80, 443]),
            "protocolo": random.choice(["TCP-SYN", "UDP"]),
            "paquetes": random.randint(2000, 15000),
            "payload_bytes": random.randint(0, 128),
        })
    elif tipo == "brute_force":
        base.update({
            "ip_origen": _rand_external_ip(),
            "ip_destino": _rand_internal_ip(),
            "puerto_destino": random.choice([22, 3389, 21, 443]),
            "protocolo": "TCP",
            "paquetes": random.randint(50, 300),   # múltiples intentos de login
            "payload_bytes": random.randint(32, 256),
        })
    elif tipo == "exfiltration":
        base.update({
            "ip_origen": _rand_internal_ip(),
            "ip_destino": _rand_external_ip(),
            "puerto_destino": random.choice([443, 21, 22]),
            "protocolo": "TCP",
            "paquetes": random.randint(300, 1200),
            "payload_bytes": random.randint(50000, 500000),  # transferencia grande saliente
        })
    elif tipo == "malware_beacon":
        base.update({
            "ip_origen": _rand_internal_ip(),
            "ip_destino": _rand_external_ip(),
            "puerto_destino": random.choice([8080, 4444, 6667, 53]),
            "protocolo": "TCP",
            "paquetes": random.randint(5, 20),      # pequeño pero periódico
            "payload_bytes": random.randint(64, 512),
        })

    return base


def generar_evento(attack_ratio=DEFAULT_ATTACK_RATIO):
    """Genera un evento benigno o de ataque según la proporción configurada."""
    if random.random() < attack_ratio:
        return generar_evento_ataque()
    return generar_evento_benigno()


class TrafficSimulator:
    """Controla la tasa de generación de eventos (paquetes/segundo simulados)."""

    def __init__(self, events_per_tick=8, attack_ratio=DEFAULT_ATTACK_RATIO):
        self.events_per_tick = events_per_tick
        self.attack_ratio = attack_ratio

    def tick(self):
        """Devuelve una lista de eventos generados en este ciclo."""
        n = max(1, int(random.gauss(self.events_per_tick, self.events_per_tick * 0.3)))
        return [generar_evento(self.attack_ratio) for _ in range(n)]
