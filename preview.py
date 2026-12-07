"""Prints sample AI alerts for every event and tone, without sending anything to Telegram."""
from datetime import datetime

import wan_monitor as w

EVENTS = {
    "se_fue_la_luz": {"cortes_de_luz_hoy_incluyendo_este": 2, "tiempo_con_luz_antes_del_corte": "3h 10m", "es_minimo": False},
    "volvio_la_luz": {"tiempo_sin_luz": "1h 25m"},
    "cambio_wan": {"cambios": [{"conexion": "WAN2 CANTV", "ahora": "se cayó (offline)"}], "conexiones_activas_ahora": 1, "conexiones_caidas_ahora": 1},
    "router_sin_contacto": {"que_paso": "el monitor no logra contactar al router"},
    "router_recuperado": {"que_paso": "el monitor volvió a tener contacto con el router", "tiempo_sin_contacto": "4m"},
}

print(f"modelo: {w.AI_MODEL or 'el del gateway'}")
for kind, facts in EVENTS.items():
    print(f"\n== {kind}")
    for tone in w.ai_tones_for(kind, facts):
        text, _ = w.request_ai_text(kind, w.build_ai_prompt(kind, facts, datetime.now(), tone))
        print(f"  [{tone}] {text or '(falló, ver el warning)'}")
