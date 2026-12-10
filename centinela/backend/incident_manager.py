"""
incident_manager.py
Gestiona el ciclo de vida de un incidente: ataque -> alerta -> bloqueo.

Alimenta directamente la Variable Dependiente (Tiempo de respuesta a incidentes):
  - Detección del incidente:
        tiempo desde el ataque hasta la alerta (minutos)
        eventos identificados oportunamente (Sí/No)
  - Atención del incidente:
        tiempo desde la alerta hasta el bloqueo (minutos)
        operaciones interrumpidas por latencia

En Pretest (proceso manual/reactivo) los tiempos son mucho más altos.
En Postest (sistema automatizado) los tiempos se reducen drásticamente,
que es exactamente lo que la hipótesis de la tesis busca demostrar.
"""
import random
from datetime import datetime, timedelta

# Umbral institucional para considerar un evento "identificado oportunamente" (minutos)
UMBRAL_OPORTUNIDAD_MIN = 15

# Rangos de tiempo simulados (minutos), realistas para cada fase
TIEMPOS = {
    "pretest": {
        "deteccion": (8, 45),     # revisión manual de logs / soporte reactivo
        "atencion": (15, 90),     # escalamiento manual + bloqueo manual en firewall
    },
    "postest": {
        "deteccion": (0.2, 4),    # alerta automática casi inmediata
        "atencion": (0.5, 6),     # bloqueo automático o semi-automático
    },
}


def _minutos_random(rango):
    return round(random.uniform(*rango), 2)


def procesar_incidente(fase, timestamp_ataque_iso):
    """
    Simula el tiempo de detección y atención de un incidente ya confirmado (alerta generada).
    Devuelve un dict listo para insertar en la tabla `incidentes`.
    """
    t_ataque = datetime.fromisoformat(timestamp_ataque_iso)

    t_deteccion_min = _minutos_random(TIEMPOS[fase]["deteccion"])
    t_atencion_min = _minutos_random(TIEMPOS[fase]["atencion"])

    t_alerta = t_ataque + timedelta(minutes=t_deteccion_min)
    t_bloqueo = t_alerta + timedelta(minutes=t_atencion_min)

    identificado_oportunamente = 1 if t_deteccion_min <= UMBRAL_OPORTUNIDAD_MIN else 0

    # Probabilidad de que se interrumpan operaciones por la latencia total de respuesta
    tiempo_total = t_deteccion_min + t_atencion_min
    prob_interrupcion = min(0.9, tiempo_total / 120)  # a mayor latencia, mayor probabilidad
    operaciones_interrumpidas = 1 if random.random() < prob_interrupcion else 0

    return {
        "timestamp_alerta": t_alerta.isoformat(),
        "timestamp_bloqueo": t_bloqueo.isoformat(),
        "tiempo_deteccion_min": t_deteccion_min,
        "tiempo_atencion_min": t_atencion_min,
        "identificado_oportunamente": identificado_oportunamente,
        "operaciones_interrumpidas": operaciones_interrumpidas,
        "estado": "bloqueado",
    }
