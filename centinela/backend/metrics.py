"""
metrics.py
Cálculo de indicadores agregados por fase (pretest/postest), listos para
exportar directamente a la Ficha de registro cronométrico (instrumento de tesis)
y para las pruebas estadísticas (t de Student / Wilcoxon).
"""
from backend import database as db


def resumen_fase(session_id, fase):
    eventos = db.query(
        "SELECT * FROM eventos WHERE session_id=? AND fase=?", (session_id, fase)
    )
    alertas = db.query(
        "SELECT * FROM alertas WHERE session_id=? AND fase=?", (session_id, fase)
    )
    incidentes = db.query(
        "SELECT * FROM incidentes WHERE session_id=? AND fase=?", (session_id, fase)
    )

    total_eventos = len(eventos)
    total_ataques = len([e for e in eventos if e["es_ataque"] == 1])
    total_paquetes = sum(e["paquetes"] or 0 for e in eventos)

    alertas_validas = [a for a in alertas if not a["es_falso_positivo"]]
    falsos_positivos = [a for a in alertas if a["es_falso_positivo"]]
    patrones_anomalos = [a for a in alertas if a["patron_anomalo"]]

    tiempos_deteccion = [i["tiempo_deteccion_min"] for i in incidentes if i["tiempo_deteccion_min"] is not None]
    tiempos_atencion = [i["tiempo_atencion_min"] for i in incidentes if i["tiempo_atencion_min"] is not None]
    oportunos = [i for i in incidentes if i["identificado_oportunamente"] == 1]
    interrumpidas = [i for i in incidentes if i["operaciones_interrumpidas"] == 1]

    def avg(lst):
        return round(sum(lst) / len(lst), 2) if lst else 0

    return {
        "fase": fase,
        # ---- Variable Independiente ----
        "paquetes_analizados": total_paquetes,
        "eventos_totales": total_eventos,
        "patrones_anomalos_detectados": len(patrones_anomalos),
        "falsos_positivos": len(falsos_positivos),
        "alertas_generadas": len(alertas_validas),
        "alertas_por_evento": round(len(alertas_validas) / total_eventos, 3) if total_eventos else 0,
        # ---- Variable Dependiente ----
        "incidentes_confirmados": len(incidentes),
        "tiempo_deteccion_prom_min": avg(tiempos_deteccion),
        "tiempo_atencion_prom_min": avg(tiempos_atencion),
        "tiempo_total_prom_min": round(avg(tiempos_deteccion) + avg(tiempos_atencion), 2),
        "identificados_oportunamente": len(oportunos),
        "pct_oportunidad": round(100 * len(oportunos) / len(incidentes), 1) if incidentes else 0,
        "operaciones_interrumpidas": len(interrumpidas),
        # ---- contexto ----
        "total_ataques_generados": total_ataques,
        "tasa_deteccion_ataques": round(100 * len(incidentes) / total_ataques, 1) if total_ataques else 0,
    }


def comparativo(session_id):
    pre = resumen_fase(session_id, "pretest")
    post = resumen_fase(session_id, "postest")

    def delta_pct(a, b):
        if not a:
            return 0
        return round(100 * (a - b) / a, 1)

    return {
        "pretest": pre,
        "postest": post,
        "reduccion_tiempo_deteccion_pct": delta_pct(pre["tiempo_deteccion_prom_min"], post["tiempo_deteccion_prom_min"]),
        "reduccion_tiempo_atencion_pct": delta_pct(pre["tiempo_atencion_prom_min"], post["tiempo_atencion_prom_min"]),
        "reduccion_tiempo_total_pct": delta_pct(pre["tiempo_total_prom_min"], post["tiempo_total_prom_min"]),
    }


def serie_temporal(session_id, fase, limite=200):
    """Devuelve incidentes ordenados en el tiempo, útil para graficar la evolución."""
    return db.query(
        """SELECT codigo, timestamp_ataque, tiempo_deteccion_min, tiempo_atencion_min,
                  identificado_oportunamente, operaciones_interrumpidas
           FROM incidentes WHERE session_id=? AND fase=?
           ORDER BY id ASC LIMIT ?""",
        (session_id, fase, limite),
    )
