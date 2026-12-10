# -*- coding: utf-8 -*-
"""Respaldo y restauración de la base de datos. Uso: python scripts/respaldo.py  |  python scripts/respaldo.py --restaurar ARCHIVO"""
import sys, shutil, sqlite3, os
from datetime import datetime
BD = os.path.join(os.path.dirname(__file__), "..", "data", "ids_sistema.db"); DEST = os.path.join(os.path.dirname(__file__), "..", "data", "respaldos")
os.makedirs(DEST, exist_ok=True)
if len(sys.argv) > 2 and sys.argv[1] == "--restaurar":
    shutil.copy(sys.argv[2], BD); print("Restaurado desde", sys.argv[2])
else:
    out = os.path.join(DEST, "ids_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".db")
    src = sqlite3.connect(BD); dst = sqlite3.connect(out); src.backup(dst); dst.close(); src.close(); print("Respaldo creado:", out)
