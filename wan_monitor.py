#!/usr/bin/env python3
"""
wan-monitor
-----------
Polls a TP-Link Omada ER605's local LuCI admin API for the real internal
status of each WAN interface, and sends a Telegram alert whenever one goes
down or comes back up.

This is a *separate* project from starr-server: its own bot, its own
Telegram channel, its own container.

Reverse-engineered from the ER605 v2.0 web UI (login.html / encrypt.js /
login.js). Key points:

1. Auth is done against ``/cgi-bin/luci/;stok=/login?form=login``.
   The password is never sent in the clear: the page first performs a
   "read" call against that same URL to fetch an RSA public key (n, e),
   then RSA-encrypts the password with a simple zero-padding scheme
   (NOT standard PKCS#1 v1.5) before POSTing it.

2. Every request to this endpoint (both the public-key "read" and the
   actual "login" write) is sent as ``application/x-www-form-urlencoded``
   with a single form field named ``data`` whose value is a JSON string:
     - read:  data={"method":"get"}
     - login: data={"method":"login","params":{"username":"...","password":"<hex>"}}

3. On success the login call returns ``{"result":{"stok":"..."}}`` and the
   response sets a ``sysauth`` cookie. All later API calls must include
   both the stok (embedded in the URL path) and the sysauth cookie.

4. WAN status lives at
   ``/cgi-bin/luci/;stok=<TOKEN>/admin/online?form=online`` (same
   data={"method":"get"} convention) and returns one entry per WAN
   interface: {"state": "up"/"down", "t_label": "WAN1", "interface": "WAN1", ...}

5. The ER605 only allows ONE active admin session at a time, and a new
   login silently invalidates whatever session was active before it — the
   API does not ask for confirmation (the "someone else is logged in"
   dialog in the web UI is purely client-side decoration; the raw API just
   kicks). So this script logs in, does its one API call, and immediately
   logs back out (``/admin/system?form=logout``, data={"method":"logout"})
   instead of holding the session open between polls — otherwise every
   time a human logged into the web UI, the next poll would silently log
   them right back out.
"""

import html
import json
import logging
import os
import random
import subprocess
import time
from collections import deque
from datetime import datetime
from dataclasses import dataclass
from typing import Callable, Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("wan-monitor")


class _RedactSecrets(logging.Filter):
    """requests/urllib3 put the full request URL (which contains the Telegram
    bot token) into their exception messages, and those end up in the logs.
    Replace any configured secret with a placeholder before it is emitted."""

    def __init__(self, secrets: list[str]):
        super().__init__()
        self.secrets = [s for s in secrets if s]

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in self.secrets:
            message = message.replace(secret, "<redacted>")
        record.msg, record.args = message, None
        return True


# --------------------------------------------------------------------------
# Config (all from environment variables so this drops straight into
# docker-compose without touching code)
# --------------------------------------------------------------------------

ROUTER_SCHEME = os.environ.get("ROUTER_SCHEME", "https")  # "https" or "http"
ROUTER_HOST = os.environ.get("ROUTER_HOST", "192.168.0.1")
ROUTER_USERNAME = os.environ.get("ROUTER_USERNAME", "admin")
ROUTER_PASSWORD = os.environ["ROUTER_PASSWORD"]  # required, no default

POLL_INTERVAL_SECONDS = int(os.environ.get("POLL_INTERVAL_SECONDS", "20"))

# Human-friendly names for each WAN interface reported by the router.
# The router labels are "WAN1", "WAN/LAN2", "WAN/LAN3".
WAN_LABELS: dict[str, str] = {
    "WAN1":     "WAN1 NETUNO",
    "WAN/LAN2": "WAN2 CANTV",
}
# Ports the router still reports but nobody cares about: no status, no alerts.
# WAN/LAN3 was Tecsoca, cancelled in December 2026.
WAN_IGNORED = {"WAN/LAN3"}
# how many consecutive failed HTTP polls (router unreachable / API broken)
# before we tell Telegram we can't even reach the router anymore
UNREACHABLE_ALERT_AFTER = int(os.environ.get("UNREACHABLE_ALERT_AFTER", "3"))

TELEGRAM_BOT_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]  # e.g. "@estadointernetcasa" or a numeric chat id
TELEGRAM_API_BASE = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"

def _env_first(*names: str) -> Optional[str]:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


# Keep secrets out of the logs (see _RedactSecrets). CLAUDE_API_TOKEN is read
# below, so look it up here directly.
for _handler in logging.getLogger().handlers:
    _handler.addFilter(_RedactSecrets([TELEGRAM_BOT_TOKEN, _env_first("DEEPSEEK_API_TOKEN", "CLAUDE_API_TOKEN") or "", ROUTER_PASSWORD]))

# How often we check Telegram for new /pausa /reanudar commands. Kept short
# and independent of POLL_INTERVAL_SECONDS so a /pausa takes effect almost
# immediately instead of waiting for the next router poll.
COMMAND_CHECK_INTERVAL_SECONDS = int(os.environ.get("COMMAND_CHECK_INTERVAL_SECONDS", "5"))
DEFAULT_PAUSE_MINUTES = int(os.environ.get("DEFAULT_PAUSE_MINUTES", "5"))
MAX_PAUSE_MINUTES = int(os.environ.get("MAX_PAUSE_MINUTES", "60"))

# Power-outage sentinel(s): one or two devices with DHCP-reserved IPs and no
# battery backup (e.g. the fridge, a smart plug), on the same network as
# this container's host. If the host running this container is on a UPS but
# the sentinels aren't, a sentinel going unreachable is a good proxy for
# "the power at home went out" (as opposed to just a WiFi/network hiccup,
# since the router itself is presumably also on the UPS).
#
# With a SECOND sentinel configured, an outage is only declared once BOTH
# devices stop responding — a single device dropping off WiFi (e.g. a
# fridge with a flaky WiFi chip) no longer triggers a false "se fue la luz"
# alert on its own. With only one sentinel configured, behavior is
# unchanged from before: that single device going down is the outage.
#
# Leave POWER_SENTINEL_IP unset to disable sentinel checking entirely.
# Leave POWER_SENTINEL2_IP unset to use just the one sentinel (old behavior).
POWER_SENTINEL_IP = os.environ.get("POWER_SENTINEL_IP", "").strip() or None
POWER_SENTINEL_LABEL = os.environ.get("POWER_SENTINEL_LABEL", "la nevera")
POWER_SENTINEL_MAC = os.environ.get("POWER_SENTINEL_MAC", "")  # informational only

POWER_SENTINEL2_IP = os.environ.get("POWER_SENTINEL2_IP", "").strip() or None
POWER_SENTINEL2_LABEL = os.environ.get("POWER_SENTINEL2_LABEL", "el smart plug")
POWER_SENTINEL2_MAC = os.environ.get("POWER_SENTINEL2_MAC", "")  # informational only

PING_TIMEOUT_SECONDS = int(os.environ.get("PING_TIMEOUT_SECONDS", "2"))

# AI-written alerts (optional). When CLAUDE_API_TOKEN is set, event alerts
# (power out/back, WAN down/up, router unreachable) are rewritten by Claude
# in a casual Venezuelan tone. This service has no Anthropic key of its own:
# it asks starr-server's claude-api gateway (which reaches Claude through its
# warp proxy). If the token is missing, AI_MESSAGES_ENABLED is false, or the
# gateway fails/times out for any reason, the plain static alert text is sent
# instead — an alert is never lost or delayed for long because of the AI step
# (and Claude is retried afterwards to edit it in, see AI_RETRY_*).
# /estado, command replies and startup messages are always static.
# The gateway is starr-server's deepseek-api (formerly claude-api; same /ask
# contract). The old CLAUDE_API_* names still work as a fallback.
CLAUDE_API_URL = (_env_first("DEEPSEEK_API_URL", "CLAUDE_API_URL") or "http://host.docker.internal:8787").rstrip("/")
CLAUDE_API_TOKEN = _env_first("DEEPSEEK_API_TOKEN", "CLAUDE_API_TOKEN")
AI_MESSAGES_ENABLED = os.environ.get("AI_MESSAGES_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
# Empty = let the gateway use its own default model (DeepSeek).
AI_MODEL = os.environ.get("AI_MODEL", "").strip() or None
AI_EFFORT = os.environ.get("AI_EFFORT", "low")
AI_TIMEOUT_SECONDS = float(os.environ.get("AI_TIMEOUT_SECONDS", "12"))
AI_MAX_TOKENS = int(os.environ.get("AI_MAX_TOKENS", "1024"))
# Append the plain factual alert under the AI text so the info is never
# buried behind a joke.
AI_KEEP_FACTUAL_LINE = os.environ.get("AI_KEEP_FACTUAL_LINE", "true").strip().lower() not in ("0", "false", "no", "off")
# warp (and so Claude) usually drops for a minute or more right when the power
# or the internet goes, which is exactly when alerts fire. When that happens
# the static alert goes out at once and Claude is retried every
# AI_RETRY_INTERVAL_SECONDS for up to AI_RETRY_WINDOW_SECONDS; if it answers,
# the same Telegram message is edited (edits don't ring the phone again).
AI_RETRY_WINDOW_SECONDS = float(os.environ.get("AI_RETRY_WINDOW_SECONDS", "300"))
AI_RETRY_INTERVAL_SECONDS = float(os.environ.get("AI_RETRY_INTERVAL_SECONDS", "30"))

BASE_URL = f"{ROUTER_SCHEME}://{ROUTER_HOST}"
LOGIN_PATH = "/cgi-bin/luci/;stok=/login?form=login"
LOCALE_PATH = "/cgi-bin/luci/;stok=/locale?form=lang"

REQUEST_HEADERS = {
    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    "X-Requested-With": "XMLHttpRequest",
    "Accept": "application/json, text/javascript, */*; q=0.01",
    # The router's cgi-bin/luci endpoints do a Referer/Origin check as a CSRF
    # guard. Without these, it responds with a generic HTTP 404 instead of
    # ever reaching the application handler (confirmed by testing).
    "Referer": f"{BASE_URL}/webpages/login.html",
    "Origin": BASE_URL,
}


# --------------------------------------------------------------------------
# RSA encryption, replicating the router's own encrypt.js
# --------------------------------------------------------------------------

def rsa_encrypt_password(password: str, modulus_hex: str, exponent_hex: str) -> str:
    """
    Replicates $.su.encrypt(val, [n, e]) from encrypt.js:

      - the password is UTF-8 encoded
      - written at the *start* of a byte buffer the size of the RSA key
        (in bytes), zero-padded at the *end* (this is NOT PKCS#1 padding)
      - RSA-encrypted with the raw public operation c = m^e mod n
      - returned as a hex string, left-zero-padded to the full key length
    """
    n = int(modulus_hex, 16)
    e = int(exponent_hex, 16)
    key_len_bytes = (n.bit_length() + 7) // 8

    msg_bytes = password.encode("utf-8")
    if len(msg_bytes) > key_len_bytes:
        raise ValueError("password too long for RSA key size")
    padded = msg_bytes + b"\x00" * (key_len_bytes - len(msg_bytes))

    m = int.from_bytes(padded, byteorder="big")
    c = pow(m, e, n)

    hex_str = format(c, "x")
    # left-pad with zeros to the full key length (2 hex chars per byte)
    hex_str = hex_str.rjust(key_len_bytes * 2, "0")
    return hex_str


# --------------------------------------------------------------------------
# Router client
# --------------------------------------------------------------------------

class RouterAuthError(Exception):
    pass


class ER605Client:
    def __init__(self, base_url: str, username: str, password: str):
        self.base_url = base_url
        self.username = username
        self.password = password
        self.session = requests.Session()
        self.stok: Optional[str] = None

    def _post_login_endpoint(self, payload: dict) -> dict:
        """POST to the (unauthenticated) login URL with the data={json} convention."""
        resp = self.session.post(
            self.base_url + LOGIN_PATH,
            data={"data": json.dumps(payload)},
            headers=REQUEST_HEADERS,
            timeout=10,
            verify=False,
        )
        resp.raise_for_status()
        return resp.json()

    def _post_authenticated(self, path_with_stok: str, payload: dict) -> dict:
        resp = self.session.post(
            self.base_url + path_with_stok,
            data={"data": json.dumps(payload)},
            headers=REQUEST_HEADERS,
            timeout=10,
            verify=False,
        )
        resp.raise_for_status()
        return resp.json()

    def _fetch_public_key(self) -> tuple[str, str]:
        body = self._post_login_endpoint({"method": "get"})
        if body.get("error_code") != "0":
            raise RouterAuthError(f"failed to fetch RSA public key: {body}")
        modulus_hex, exponent_hex = body["result"]["password"]
        return modulus_hex, exponent_hex

    def _fetch_uptime(self) -> int:
        """
        The login page calls this ("u()" in login.js) right before encrypting
        the password every single time. It uses a *different* wire format
        than the login endpoint: plain ``operation=read`` form data, not the
        ``data={json}`` wrapper.
        """
        resp = self.session.post(
            self.base_url + LOCALE_PATH,
            data={"operation": "read"},
            headers=REQUEST_HEADERS,
            timeout=10,
            verify=False,
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("error_code") != "0":
            raise RouterAuthError(f"failed to fetch router uptime: {body}")
        return int(body["result"]["uptime"])

    def login(self) -> None:
        modulus_hex, exponent_hex = self._fetch_public_key()
        uptime = self._fetch_uptime()

        # This is the piece that isn't visible anywhere in encrypt.js itself:
        # the password widget (chunk-common.js, password plugin's
        # "doEncrypt") appends "_<router uptime in seconds>" to the plaintext
        # before RSA-encrypting it, whenever withTimestamp=true (which it is
        # for the login form). Without this suffix the router accepts the
        # request but rejects the login with error_code 700, even though the
        # credentials and the RSA math are both correct.
        plaintext = f"{self.password}_{uptime}"
        encrypted_password = rsa_encrypt_password(plaintext, modulus_hex, exponent_hex)

        body = self._post_login_endpoint(
            {
                "method": "login",
                "params": {"username": self.username, "password": encrypted_password},
            }
        )
        if body.get("error_code") != "0":
            raise RouterAuthError(f"login failed: {body}")

        self.stok = body["result"]["stok"]
        log.info("Logged in to router, stok=%s...", self.stok[:8])

    def logout(self) -> None:
        """
        Best-effort: release the single admin-session slot the ER605
        enforces, so a human can log into the web UI without this script's
        next poll silently kicking them back out. Never raises — if logout
        itself fails, the session was probably already gone anyway (e.g.
        someone else's login already replaced it).
        """
        if not self.stok:
            return
        path = f"/cgi-bin/luci/;stok={self.stok}/admin/system?form=logout"
        try:
            self._post_authenticated(path, {"method": "logout"})
        except (RouterAuthError, requests.RequestException) as exc:
            log.debug("Logout call failed (harmless): %s", exc)
        finally:
            self.stok = None

    def get_wan_status(self) -> list[dict]:
        """
        Logs in, fetches WAN status, and immediately logs back out again —
        every single call. See the module docstring (point 5) for why:
        holding the session open between polls means every time a human
        logs into the web UI, this script's very next poll would silently
        log them right back out, since the router only allows one active
        admin session and a fresh login just replaces whatever was there
        with no confirmation. Logging out right away keeps the window
        where this script "owns" the session down to a couple of requests
        every POLL_INTERVAL_SECONDS instead of indefinitely.

        Returns a list like:
          [{"state": "up", "t_label": "WAN1", "interface": "WAN1", ...}, ...]
        """
        self.login()
        try:
            path = f"/cgi-bin/luci/;stok={self.stok}/admin/online?form=online"
            body = self._post_authenticated(path, {"method": "get"})
            if body.get("error_code") != "0":
                raise RouterAuthError(f"WAN status call failed: {body}")
            return body["result"]
        finally:
            self.logout()


# --------------------------------------------------------------------------
# Power-outage sentinel (ping)
# --------------------------------------------------------------------------

def format_duration(seconds: float) -> str:
    """Compact human-readable duration, e.g. '2h 5m', '5m 30s', '12s'."""
    total = max(0, int(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def ping_host(ip: str, timeout_seconds: int = PING_TIMEOUT_SECONDS) -> bool:
    """True if `ip` answers a single ICMP echo request within timeout_seconds."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout_seconds), ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 2,
        )
        return result.returncode == 0
    except Exception as exc:  # noqa: BLE001 - ping shelling out can fail in many ways
        log.warning("ping to %s raised an exception: %s", ip, exc)
        return False


# --------------------------------------------------------------------------
# AI-written alerts (via starr-server's claude-api gateway)
# --------------------------------------------------------------------------

AI_SYSTEM_PROMPT = """Eres un gocho (de los Andes venezolanos) que le avisa a su familia por \
Telegram lo que pasa con la luz y el internet de la casa. Escribes como se habla, no como un bot.

Te doy los datos del evento, el tono de este aviso y unos ejemplos. Los ejemplos mandan: copia su \
forma de hablar, su ritmo y su vocabulario, pero escribe una frase nueva. No agregues modismos de \
otras regiones ni de otros países. No uses "mijo" ni "ñero": aquí no se dicen así.

Reglas:
- Máximo 2 frases cortas (menos de 240 caracteres en total). Un emoji como mucho.
- Usa SOLO los datos del evento. No inventes cifras, causas ni duraciones. Si "es_minimo" es true, \
la duración es "al menos" ese tiempo.
- Las groserías son solo para las malas noticias y solo si el tono las pide. Van contra la luz, el internet o la situación, nunca contra alguien de la familia.
- No repitas los avisos anteriores.
- Responde solo con el aviso: texto plano, un párrafo, sin comillas ni explicaciones."""

# The tone is drawn here, not left to the model: each request is independent, so
# it can't honor "swear now and then". name -> (weight, instruction)
AI_TONES = {
    "tranquilo": (4, "relajado y cariñoso, con humor suave y sin groserías"),
    "dramatico": (3, "exagerado y sentido, drama de telenovela, sin groserías"),
    "arrecho": (3, "con la piedra afuera: putea con ganas"),
}

# A couple of these are offered per alert, skipping those in recent messages, so
# the model doesn't lean on the same ones every time.
AI_EXPRESSIONS = ["pues", "mi amor", "ajá", "ay Dios", "ave María", "qué vaina", "qué embarcada",
                  "este peo", "patatús", "pingo", "toche", "no sea tan toche"]
AI_SWEARS = ["coño", "coñoelamadre", "carajo", "nojoda"]
# Complaint-flavored expressions: out of place when the news is good.
AI_BAD_NEWS_EXPRESSIONS = {"qué vaina", "qué embarcada", "este peo", "patatús", "pingo", "toche", "no sea tan toche"}
AI_POWER_BACK_CLOSER = ('Cierra con un toque cómico tipo "a cargar toda esa mierda con calma" '
                        '(la única grosería permitida en una buena noticia).')

# These examples ARE the voice of the bot. Edit them to sound like your family.
AI_EXAMPLES = {
    "se_fue_la_luz": {
        "tranquilo": ["Bueno pues... se fue la luz. Vamos buscando las velas y no abran mucho la nevera.",
                      "Ah vaina, nos quedamos sin luz. Paciencia, mano, que eso en un ratico vuelve."],
        "dramatico": ["¡Ay, Virgencita de la Consolación! Se fue la luz y yo con el celular sin cargar.",
                      "Otra vez a oscuras, pues. Uno que no ha hecho nada para merecer esto."],
        "arrecho": ["¡Se fue la luz, nojoda! Qué ladilla con esta vaina.",
                    "Coño de la madre, otra vez sin luz. Esa gente de Corpoelec sí es bien arrecha, ¡no me crea tan toche!"],
    },
    "volvio_la_luz": {
        "tranquilo": ["Bueno, familia, volvió la luz a las 11:08 tras 4h 2m; fue el único corte de hoy, así que a cargar toda esa mierda con calma 😊",
                      "Ajá, volvió la luz. Vamos poniendo a cargar todo antes de que se arrepienta, con calma.",
                      "Ya hay luz otra vez, gracias a Dios. A prender el bombillo y a montar el cafecito."],
        "dramatico": ["¡Ay, volvió la luz a las 2:30! Casi lloro de la emoción, ya estaba rezando con la vela en la mano.",
                      "¡Ajá! Volvió la luz... Tres horas y pico a oscuras, a cargar toda esa mierda con calma.",
                      "¡Milagro, volvió la luz! Casi lloro, mano, ya estaba hablando con las velas.",
                      "¡Se hizo la luz! Vuelve la nevera a la vida y yo con ella.",
                      "¡Llegó la luz! Ya era hora, vale, a cargar esos peroles."],
    },
    "cambio_wan": {
        "tranquilo": ["Se cayó uno de los internet, pues, pero los otros aguantan. Tranquilos.",
                      "Ya volvió el internet que andaba perdido. Todo fino otra vez."],
        "dramatico": ["Nos abandonó un internet, así, sin despedirse. Menos mal quedan los otros.",
                      "¡Regresó el internet pródigo! Ya lo estábamos llorando."],
        "arrecho": ["Se cayó otra vez ese internet de mierda. Menos mal hay repuesto, nojoda."],
    },
    "router_sin_contacto": {
        "tranquilo": ["No consigo hablar con el router, pues. Vamos a echarle un ojito cuando se pueda."],
        "dramatico": ["El router no me contesta. Le hablo y le hablo y nada, como ex resentido."],
        "arrecho": ["Este router toche no me responde. Vayan a verlo, que qué ladilla."],
    },
    "router_recuperado": {
        "tranquilo": ["Ya el router me contesta otra vez. Sigo pendiente, pues."],
        "dramatico": ["¡Resucitó el router! Yo ya le estaba rezando el novenario."],
    },
}

# The prompt asks for <240 chars in one paragraph. Anything well past that, or
# with line breaks, is the model thinking out loud (a draft plus "version
# corregida", etc.) and must not reach the family's phones.
AI_MAX_ALERT_CHARS = 400

_recent_ai_messages: deque = deque(maxlen=4)


def ai_enabled() -> bool:
    return bool(CLAUDE_API_TOKEN) and AI_MESSAGES_ENABLED


def ai_tones_for(kind: str, facts: dict) -> list[str]:
    """Swearing is for bad news only: nothing "arrecho" when something comes back."""
    changes = facts.get("cambios") or []
    good_news = kind in ("volvio_la_luz", "router_recuperado") or (
        kind == "cambio_wan" and bool(changes) and all(c["ahora"].startswith("volvió") for c in changes)
    )
    return [t for t in AI_TONES if not (good_news and t == "arrecho")]


def build_ai_prompt(kind: str, facts: dict, when: datetime, tone: Optional[str] = None) -> str:
    """`when` is the time of the event, so a late retry still talks about it."""
    event = {
        "evento": kind,
        "hora_local": when.strftime("%H:%M"),
        "dia_semana": ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"][when.weekday()],
        **facts,
    }
    if tone is None:
        tones = ai_tones_for(kind, facts)
        tone = random.choices(tones, weights=[AI_TONES[t][0] for t in tones])[0]
    user_prompt = "Evento:\n" + json.dumps(event, ensure_ascii=False, indent=2)
    user_prompt += f"\n\nTono de este aviso: {AI_TONES[tone][1]}."
    recent = " ".join(_recent_ai_messages).lower()
    good_news = tone != "arrecho" and "arrecho" not in ai_tones_for(kind, facts)
    pool = [e for e in AI_EXPRESSIONS if not (good_news and e in AI_BAD_NEWS_EXPRESSIONS)]
    fresh = [e for e in pool if e.lower() not in recent] or pool
    user_prompt += "\nPuedes usar, si cae natural: " + ", ".join(random.sample(fresh, min(2, len(fresh)))) + "."
    if kind == "volvio_la_luz":
        user_prompt += "\n" + AI_POWER_BACK_CLOSER
    if tone == "arrecho":
        swears = [e for e in AI_SWEARS if e not in recent] or AI_SWEARS
        user_prompt += f"\nGrosería para este aviso: {random.choice(swears)}."
    elif kind != "volvio_la_luz":
        user_prompt += "\nSin groserías en este aviso."
    examples = AI_EXAMPLES.get(kind, {}).get(tone, [])
    if examples:
        user_prompt += "\n\nEjemplos de cómo hablas (no los copies tal cual):\n" + "\n".join(f"- {e}" for e in examples)
    if _recent_ai_messages:
        user_prompt += "\n\nAvisos anteriores (no repetir):\n" + "\n".join(f"- {m}" for m in _recent_ai_messages)
    return user_prompt


def request_ai_text(kind: str, user_prompt: str) -> tuple[Optional[str], bool]:
    """
    Asks claude-api for the alert text. Returns (text, retryable): text is
    None on any failure, and retryable says whether trying again later makes
    sense (gateway/warp/network trouble) or not (Claude answered something
    unusable).
    """
    # The main loop is single-threaded, so a slow gateway must never stall
    # command polling and router/power checks: one try with a short timeout.
    # The gateway gets a slightly shorter timeout so it answers 504 cleanly first.
    try:
        resp = requests.post(
            f"{CLAUDE_API_URL}/ask",
            headers={"Authorization": f"Bearer {CLAUDE_API_TOKEN}", "X-Caller": "wan-monitor"},
            json={
                **({"model": AI_MODEL} if AI_MODEL else {}),
                "effort": AI_EFFORT,
                "max_tokens": AI_MAX_TOKENS,
                "system": AI_SYSTEM_PROMPT,
                "prompt": user_prompt,
                "timeout": max(AI_TIMEOUT_SECONDS - 2, 1),
            },
            timeout=AI_TIMEOUT_SECONDS,
        )
        if resp.status_code != 200:
            log.warning("deepseek-api answered %s: %s", resp.status_code, resp.text[:300])
            # 400/401 won't fix themselves; 502/504 (warp down, timeouts) might.
            return None, resp.status_code >= 500
        result = resp.json()
    except Exception as exc:  # noqa: BLE001 - an alert must go out no matter what
        log.warning("deepseek-api request failed (%s): %s", type(exc).__name__, exc)
        return None, True

    text = (result.get("text") or "").strip()
    stop_reason = result.get("stop_reason")
    if stop_reason in ("refusal", "max_tokens") or not text:
        log.warning("AI message unusable (stop_reason=%s, %d chars)", stop_reason, len(text))
        return None, False
    if "\n" in text or len(text) > AI_MAX_ALERT_CHARS:
        log.warning("AI message has the wrong shape (%d chars, multi-line=%s)", len(text), "\n" in text)
        return None, False

    usage = result.get("usage") or {}
    log.info(
        "AI alert generated (%s, in=%s out=%s tokens, request_id=%s)",
        kind, usage.get("input_tokens"), usage.get("output_tokens"), result.get("request_id"),
    )
    _recent_ai_messages.append(text)
    return text, False


def ai_alert_html(text: str, fallback: str) -> str:
    # Telegram parse_mode is HTML: escape whatever the model produced.
    body = html.escape(text)
    return f"{body}\n\n{fallback}" if AI_KEEP_FACTUAL_LINE else body


@dataclass
class PendingAIAlert:
    kind: str
    facts: dict
    fallback: str
    when: datetime
    message_id: int
    give_up_at: float
    next_try_at: float


# Only the latest alert is retried: once a newer one goes out, rewriting an
# older message would only add stale noise ("a esperar que vuelva" when the
# power is already back).
_pending_ai_alert: Optional[PendingAIAlert] = None


def send_alert(kind: str, facts: dict, fallback: str, silent: bool) -> None:
    """
    Sends an event alert. `fallback` is the plain static alert (already
    HTML-safe). With AI enabled, Claude's text goes on top; if claude-api
    can't be reached, the static alert is sent right away and Claude is
    retried in the background (see retry_pending_ai_alert).
    """
    global _pending_ai_alert
    _pending_ai_alert = None
    if not ai_enabled():
        send_telegram_message(fallback, silent=silent)
        return

    when = datetime.now()
    text, retryable = request_ai_text(kind, build_ai_prompt(kind, facts, when))
    if text:
        send_telegram_message(ai_alert_html(text, fallback), silent=silent)
        return

    message_id = send_telegram_message(fallback, silent=silent)
    if retryable and message_id is not None and AI_RETRY_WINDOW_SECONDS > 0:
        now = time.time()
        _pending_ai_alert = PendingAIAlert(
            kind, facts, fallback, when, message_id,
            give_up_at=now + AI_RETRY_WINDOW_SECONDS,
            next_try_at=now + AI_RETRY_INTERVAL_SECONDS,
        )
        log.info("Static %s alert sent; retrying Claude for up to %ss to edit it", kind, int(AI_RETRY_WINDOW_SECONDS))
    else:
        log.info("Static %s alert sent", kind)


def retry_pending_ai_alert() -> None:
    """Called every loop: one retry when due, then edit the message or give up."""
    global _pending_ai_alert
    pending = _pending_ai_alert
    if pending is None or time.time() < pending.next_try_at:
        return

    text, retryable = request_ai_text(pending.kind, build_ai_prompt(pending.kind, pending.facts, pending.when))
    if text:
        _pending_ai_alert = None
        edit_telegram_message(pending.message_id, ai_alert_html(text, pending.fallback))
        log.info("Edited %s alert with Claude's text", pending.kind)
        return

    now = time.time()
    if not retryable or now + AI_RETRY_INTERVAL_SECONDS > pending.give_up_at:
        _pending_ai_alert = None
        log.info("Giving up on Claude for the %s alert; the static text stays", pending.kind)
    else:
        pending.next_try_at = now + AI_RETRY_INTERVAL_SECONDS


# --------------------------------------------------------------------------
# Telegram
# --------------------------------------------------------------------------

def send_telegram_message(text: str, silent: bool = True) -> Optional[int]:
    """Silent by default (no sound/vibration on the phone): WAN/router alerts,
    command replies and status messages. Only power alerts pass silent=False.
    Returns the sent message's id, or None if it failed."""
    url = f"{TELEGRAM_API_BASE}/sendMessage"
    data = {"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "HTML"}
    if silent:
        data["disable_notification"] = "true"
    try:
        resp = requests.post(
            url,
            data=data,
            timeout=10,
        )
        if resp.status_code != 200:
            log.error("Telegram send failed: %s %s", resp.status_code, resp.text)
            return None
        return resp.json().get("result", {}).get("message_id")
    except (requests.RequestException, ValueError) as exc:
        log.error("Telegram send raised an exception: %s", exc)
        return None


def edit_telegram_message(message_id: int, text: str) -> None:
    """Replaces a sent message's text. Telegram doesn't notify for edits."""
    try:
        resp = requests.post(
            f"{TELEGRAM_API_BASE}/editMessageText",
            data={"chat_id": TELEGRAM_CHAT_ID, "message_id": message_id, "text": text, "parse_mode": "HTML"},
            timeout=10,
        )
        if resp.status_code != 200:
            log.error("Telegram edit failed: %s %s", resp.status_code, resp.text)
    except requests.RequestException as exc:
        log.error("Telegram edit raised an exception: %s", exc)


def get_telegram_updates(offset: Optional[int]) -> list[dict]:
    """Long-poll-free fetch of new updates (timeout=0: return immediately)."""
    params = {"timeout": 0}
    if offset is not None:
        params["offset"] = offset
    try:
        resp = requests.get(f"{TELEGRAM_API_BASE}/getUpdates", params=params, timeout=10)
        resp.raise_for_status()
        body = resp.json()
        if not body.get("ok"):
            log.warning("getUpdates returned not-ok: %s", body)
            return []
        return body.get("result", [])
    except requests.RequestException as exc:
        log.warning("getUpdates failed: %s", exc)
        return []


def _chat_matches_target(chat: dict) -> bool:
    """Only accept commands from the configured channel/chat, not wherever else this bot may end up."""
    target = TELEGRAM_CHAT_ID.strip()
    chat_id = chat.get("id")
    username = chat.get("username")
    if target.lstrip("-").isdigit():
        return str(chat_id) == target
    if target.startswith("@") and username:
        return f"@{username}".lower() == target.lower()
    return False


def parse_command(text: str) -> Optional[tuple[str, Optional[int]]]:
    text = (text or "").strip()
    if not text.startswith("/"):
        return None
    parts = text[1:].split("@")[0].split()  # strip a "@botname" suffix Telegram sometimes appends
    if not parts:
        return None
    cmd = parts[0].lower()
    minutes = None
    if len(parts) > 1:
        try:
            minutes = int(parts[1])
        except ValueError:
            minutes = None
    return cmd, minutes


def process_telegram_commands(
    offset: Optional[int],
    paused_until: Optional[float],
    build_status: Callable[[], str],
) -> tuple[Optional[int], Optional[float]]:
    """
    Checks for new /pausa /reanudar /estado commands sent to the channel and
    acts on them. Returns the (possibly updated) update-offset and
    paused_until timestamp for the caller to keep using. `build_status`
    returns the full /estado report (pause, WAN and power sentinel state).
    """
    updates = get_telegram_updates(offset)
    for update in updates:
        offset = update["update_id"] + 1
        post = update.get("channel_post") or update.get("message")
        if not post or "text" not in post or not _chat_matches_target(post.get("chat", {})):
            continue

        parsed = parse_command(post["text"])
        if not parsed:
            continue
        cmd, minutes = parsed

        if cmd in ("pausa", "pause"):
            minutes = minutes or DEFAULT_PAUSE_MINUTES
            minutes = max(1, min(minutes, MAX_PAUSE_MINUTES))
            paused_until = time.time() + minutes * 60
            send_telegram_message(
                f"⏸️ Monitoreo del router pausado {minutes} min — puedes entrar al panel "
                f"tranquilo. El sensor de luz sigue activo. Usa /reanudar para retomar antes."
            )
            log.info("Router polling paused for %s minutes via Telegram command", minutes)
        elif cmd in ("reanudar", "resume", "continuar"):
            if paused_until:
                paused_until = None
                send_telegram_message("▶️ Monitoreo del router reanudado.")
                log.info("Router polling resumed via Telegram command")
            else:
                send_telegram_message("El monitoreo ya estaba activo (no estaba pausado).")
        elif cmd in ("estado", "status"):
            send_telegram_message(build_status(), silent=True)

    return offset, paused_until


# --------------------------------------------------------------------------
# Main monitoring loop
# --------------------------------------------------------------------------

@dataclass
class InterfaceState:
    label: str
    state: str  # "up" / "down" / "unknown"


def friendly_label(iface: dict) -> str:
    raw = iface.get("t_label") or iface.get("interface", "?")
    return WAN_LABELS.get(raw, raw)


def format_status_line(iface: dict) -> str:
    label = friendly_label(iface)
    state = iface.get("state", "unknown")
    emoji = "✅" if state == "up" else "🔴"
    return f"{emoji} {label}: {state}"


def main() -> None:
    log.info(
        "Starting wan-monitor for %s (poll every %ss, commands checked every %ss)",
        BASE_URL,
        POLL_INTERVAL_SECONDS,
        COMMAND_CHECK_INTERVAL_SECONDS,
    )

    client = ER605Client(BASE_URL, ROUTER_USERNAME, ROUTER_PASSWORD)
    if ai_enabled():
        log.info(
            "AI-written alerts enabled via %s (model=%s, effort=%s, timeout=%ss)",
            CLAUDE_API_URL, AI_MODEL, AI_EFFORT, AI_TIMEOUT_SECONDS,
        )
    else:
        log.info("AI-written alerts disabled (static alert text) — set DEEPSEEK_API_TOKEN to enable")

    last_known: dict[str, str] = {}
    down_since: dict[str, float] = {}  # label -> loop_start when it went "down"
    consecutive_failures = 0
    unreachable_alert_sent = False
    first_failure_at: Optional[float] = None
    last_wan_ok_at: Optional[float] = None  # when the router last answered a poll
    # Context for AI-written alerts (counters are per local calendar day)
    wan_outages_today: dict[str, int] = {}
    power_outages_today = 0
    counters_date = datetime.now().date()
    power_up_since: Optional[float] = None  # when power was last seen up (or monitor start)
    power_up_since_is_lower_bound = True  # True until we've witnessed an actual restore
    first_poll = True

    power_sentinels: list[dict[str, str]] = []
    if POWER_SENTINEL_IP:
        power_sentinels.append({"ip": POWER_SENTINEL_IP, "label": POWER_SENTINEL_LABEL, "mac": POWER_SENTINEL_MAC})
    if POWER_SENTINEL2_IP:
        power_sentinels.append({"ip": POWER_SENTINEL2_IP, "label": POWER_SENTINEL2_LABEL, "mac": POWER_SENTINEL2_MAC})

    power_all_down: Optional[bool] = None  # None = not checked yet
    power_last_state: dict[str, bool] = {}  # label -> last known reachability (debug logging only)
    power_down_since: Optional[float] = None
    power_first_poll = True
    for sentinel in power_sentinels:
        log.info(
            "Power-outage sentinel enabled: %s (%s)%s",
            sentinel["label"],
            sentinel["ip"],
            f" mac={sentinel['mac']}" if sentinel["mac"] else "",
        )
    if len(power_sentinels) >= 2:
        log.info("2+ sentinels configured — outage only declared when ALL of them stop responding.")

    # /pausa /reanudar /estado support. paused_until is a time.time()
    # deadline, or None when not paused. telegram_offset tracks which
    # updates we've already seen; primed once at startup so we don't act
    # on old messages sent before this container started.
    paused_until: Optional[float] = None
    backlog = get_telegram_updates(None)
    telegram_offset = (backlog[-1]["update_id"] + 1) if backlog else None
    send_telegram_message(
        "ℹ️ Comandos disponibles: /pausa [minutos] (default "
        f"{DEFAULT_PAUSE_MINUTES}, máx {MAX_PAUSE_MINUTES}), /reanudar, /estado — "
        "para pausar el chequeo del router mientras entras al panel web."
    )

    last_router_check = 0.0
    last_power_check = 0.0

    def build_status() -> str:
        """Report for /estado. WAN state comes from the last poll (never
        logs into the router here — that would kick a human out of the
        panel); power sentinels are pinged live since that's cheap."""
        now = time.time()
        lines = []

        if paused_until:
            remaining = max(0, int(paused_until - now))
            lines.append(f"⏸️ Monitoreo del router pausado — quedan ~{remaining // 60}m {remaining % 60}s.")
        else:
            lines.append("▶️ Monitoreo activo (no pausado).")

        lines.append("")
        lines.append("🌐 Conexiones:")
        if last_known:
            for label, state in last_known.items():
                lines.append(f"{'✅' if state == 'up' else '🔴'} {label}: {state}")
            if last_wan_ok_at is not None:
                lines.append(f"(último chequeo hace {format_duration(now - last_wan_ok_at)})")
        else:
            lines.append("Sin datos todavía (aún no hay un chequeo exitoso).")
        if unreachable_alert_sent:
            lines.append("⚠️ El router no responde actualmente — los datos pueden estar desactualizados.")

        if power_sentinels:
            lines.append("")
            lines.append("🔌 Sensores de luz:")
            results = {s["label"]: ping_host(s["ip"]) for s in power_sentinels}
            for label, ok in results.items():
                lines.append(f"{'✅ con luz' if ok else '🔴 sin responder'} — {label}")
            if all(not ok for ok in results.values()):
                if power_down_since is not None:
                    lines.append(f"Sin luz desde hace {format_duration(now - power_down_since)}.")
            elif any(not ok for ok in results.values()):
                lines.append("Hay luz (al menos un sensor responde).")

        return "\n".join(lines)

    while True:
        loop_start = time.time()

        if datetime.now().date() != counters_date:
            counters_date = datetime.now().date()
            wan_outages_today.clear()
            power_outages_today = 0

        telegram_offset, paused_until = process_telegram_commands(telegram_offset, paused_until, build_status)
        retry_pending_ai_alert()

        if paused_until and loop_start >= paused_until:
            paused_until = None
            send_telegram_message("▶️ Se cumplió el tiempo de pausa — reanudando monitoreo del router.")

        router_check_due = (loop_start - last_router_check) >= POLL_INTERVAL_SECONDS

        if router_check_due and paused_until:
            log.debug("Router check due but paused until %s — skipping", paused_until)
            last_router_check = loop_start

        elif router_check_due:
            last_router_check = loop_start
            try:
                interfaces = [
                    i for i in client.get_wan_status()
                    if (i.get("t_label") or i.get("interface")) not in WAN_IGNORED
                ]
                consecutive_failures = 0
                last_wan_ok_at = loop_start

                if unreachable_alert_sent:
                    if first_failure_at is not None:
                        down_for = format_duration(loop_start - first_failure_at)
                        static = (
                            f"✅ El router vuelve a responder (estuvo sin contacto {down_for}). "
                            f"Reanudando monitoreo de WAN."
                        )
                        facts = {"que_paso": "el monitor volvió a tener contacto con el router", "tiempo_sin_contacto": down_for}
                    else:
                        static = "✅ El router vuelve a responder. Reanudando monitoreo de WAN."
                        facts = {"que_paso": "el monitor volvió a tener contacto con el router"}
                    send_alert("router_recuperado", facts, static, silent=True)
                    unreachable_alert_sent = False
                first_failure_at = None

                changes = []
                for iface in interfaces:
                    label = friendly_label(iface)
                    state = iface.get("state", "unknown")
                    previous = last_known.get(label)

                    if previous is not None and previous != state:
                        changes.append((label, previous, state))
                        if state == "down":
                            down_since[label] = loop_start
                            wan_outages_today[label] = wan_outages_today.get(label, 0) + 1
                    last_known[label] = state

                if first_poll:
                    summary = "\n".join(format_status_line(i) for i in interfaces)
                    send_telegram_message(f"🟢 Monitor WAN iniciado.\n\nEstado actual:\n{summary}", silent=True)
                    first_poll = False
                elif changes:
                    lines = []
                    ai_changes = []
                    for label, previous, state in changes:
                        if state == "up":
                            since = down_since.pop(label, None)
                            if since is not None:
                                down_for = format_duration(loop_start - since)
                                lines.append(f"✅ {label} volvió a estar ONLINE (estuvo caído {down_for})")
                                ai_changes.append({"conexion": label, "ahora": "volvió (online)", "tiempo_caida": down_for})
                            else:
                                lines.append(f"✅ {label} volvió a estar ONLINE")
                                ai_changes.append({"conexion": label, "ahora": "volvió (online)"})
                        else:
                            lines.append(f"🔴 {label} se CAYÓ")
                            ai_changes.append({
                                "conexion": label,
                                "ahora": "se cayó (offline)",
                                "caidas_hoy": wan_outages_today.get(label, 1),
                            })
                    others_up = [l for l, st in last_known.items() if st == "up"]
                    others_down = [l for l, st in last_known.items() if st != "up"]
                    facts = {
                        "cambios": ai_changes,
                        "conexiones_activas_ahora": others_up,
                        "conexiones_caidas_ahora": others_down,
                        "nota": "son 2 salidas de internet de la casa (proveedores distintos); que una caiga no significa que se quedaron sin internet si otras siguen activas",
                    }
                    send_alert("cambio_wan", facts, "\n".join(lines), silent=True)
                    for label, previous, state in changes:
                        log.info("%s: %s -> %s", label, previous, state)

            except RouterAuthError as exc:
                log.error("Auth/API error talking to router: %s", exc)
                consecutive_failures += 1
                if first_failure_at is None:
                    first_failure_at = loop_start
            except requests.RequestException as exc:
                log.error("Network error talking to router: %s", exc)
                consecutive_failures += 1
                if first_failure_at is None:
                    first_failure_at = loop_start

            if consecutive_failures == UNREACHABLE_ALERT_AFTER and not unreachable_alert_sent:
                static = (
                    f"⚠️ No se puede contactar al router ({ROUTER_HOST}) desde hace "
                    f"{UNREACHABLE_ALERT_AFTER * POLL_INTERVAL_SECONDS}s. "
                    f"Puede ser el router, la red local, o el propio script."
                )
                facts = {
                    "que_paso": "el monitor no logra contactar al router",
                    "segundos_sin_contacto": UNREACHABLE_ALERT_AFTER * POLL_INTERVAL_SECONDS,
                    "posibles_causas": "el router, la red local o el propio monitor (no se sabe cuál)",
                }
                send_alert("router_sin_contacto", facts, static, silent=True)
                unreachable_alert_sent = True

        # Power-outage sentinel: on its own schedule, independent of both the
        # WAN check above AND of /pausa — /pausa only pauses talking to the
        # router (that's what causes the session-kick problem), and losing
        # power-outage detection just because you're browsing the router UI
        # would defeat the point of having it.
        if power_sentinels and (loop_start - last_power_check) >= POLL_INTERVAL_SECONDS:
            last_power_check = loop_start
            results = {s["label"]: ping_host(s["ip"]) for s in power_sentinels}
            currently_all_down = all(not ok for ok in results.values())

            # Per-device debug logging only (no Telegram alert here) — this is
            # what lets one sentinel's WiFi hiccup show up in the logs without
            # bothering you on Telegram; only the combined state below alerts.
            for label, ok in results.items():
                prev = power_last_state.get(label)
                if prev is not None and prev != ok:
                    log.info("power sentinel %s: %s -> %s", label, prev, ok)
                power_last_state[label] = ok

            if power_first_poll:
                lines = [
                    f"{'con luz ✅' if ok else 'SIN responder 🔴 (revisa si hay luz)'} — {label}"
                    for label, ok in results.items()
                ]
                header = "🔌 Sensor de luz iniciado:" if len(power_sentinels) == 1 else "🔌 Sensores de luz iniciados:"
                send_telegram_message(header + "\n" + "\n".join(lines), silent=False)
                power_first_poll = False
                if currently_all_down:
                    power_down_since = loop_start
                    power_up_since = None
                else:
                    power_up_since = loop_start
            elif power_all_down is not None and currently_all_down != power_all_down:
                if currently_all_down:
                    who = " y ".join(s["label"] for s in power_sentinels)
                    power_outages_today += 1
                    facts = {
                        "que_paso": "se fue la luz en la casa (los dispositivos sin batería dejaron de responder)",
                        "cortes_de_luz_hoy_incluyendo_este": power_outages_today,
                    }
                    if power_up_since is not None:
                        facts["tiempo_con_luz_antes_del_corte"] = format_duration(loop_start - power_up_since)
                        facts["es_minimo"] = power_up_since_is_lower_bound
                    static = f"🔌 Se fue la luz ({who} dejaron de responder)"
                    send_alert("se_fue_la_luz", facts, static, silent=False)
                    power_down_since = loop_start
                    power_up_since = None
                else:
                    which_back = ", ".join(label for label, ok in results.items() if ok)
                    facts = {
                        "que_paso": "volvió la luz en la casa",
                        "cortes_de_luz_hoy": power_outages_today,
                    }
                    if power_down_since is not None:
                        down_for = format_duration(loop_start - power_down_since)
                        facts["tiempo_sin_luz"] = down_for
                        static = f"💡 Volvió la luz ({which_back} responde de nuevo, estuvo sin luz {down_for})"
                    else:
                        static = f"💡 Volvió la luz ({which_back} responde de nuevo)"
                    send_alert("volvio_la_luz", facts, static, silent=False)
                    power_down_since = None
                    power_up_since = loop_start
                    power_up_since_is_lower_bound = False
                log.info("power sentinels combined: %s -> %s", power_all_down, currently_all_down)

            power_all_down = currently_all_down

        time.sleep(COMMAND_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
