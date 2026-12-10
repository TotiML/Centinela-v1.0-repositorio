# Centinela v1.0 - Sistema de detección de ciberataques (entorno de laboratorio simulado)

Tesis: *Efecto de un sistema de detección de ciberataques en el tiempo de respuesta a incidentes de una cooperativa financiera, Huánuco, 2026* - Mendoza López, Marco Antonio.

## Instalación (Windows 11 / PowerShell)
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m unittest discover -s tests -t . -v   # 18 pruebas, deben pasar
python -m backend.app                          # http://localhost:5000
```
Usuarios iniciales (cambiar con variables de entorno `CENTINELA_PASS_ANALISTA`, `CENTINELA_PASS_JEFE` y `CENTINELA_SECRET`):
`analista / analista123` (opera) y `jefe / jefe123` (solo consulta, RN-02).

## Modos
- **Simulación**: el simulador genera tráfico y tiempos (sirve para demostrar la interfaz).
- **Laboratorio**: los eventos llegan por `POST /api/lab/evento` con la hora real del ataque; el tiempo de detección se calcula con el reloj del sistema. Ver `scripts/lab_registrar_evento.py`.

## Respaldo
`python scripts/respaldo.py` crea un respaldo en `data/respaldos/`; `--restaurar ARCHIVO` lo restaura.

## Estructura
`backend/` (API, motor, incidentes, métricas, BD) · `frontend/` (panel web) · `tests/` (pruebas) · `scripts/` (laboratorio y respaldo) · `data/` (base SQLite, no versionada).
