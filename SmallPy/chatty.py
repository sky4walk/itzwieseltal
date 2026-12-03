#!/usr/bin/env python3
"""
chatty - kleiner selbstgehosteter Chatserver in einer einzigen Datei.

Die drei Browserseiten stehen als Textkonstanten ganz unten in dieser Datei.

Abhaengigkeiten:  pip install "fastapi" "uvicorn[standard]"
Alles andere (Passwort-Hashing, JSON, Dateien) kommt aus der Standardbibliothek.

Start:
    uvicorn chatty:app --host 127.0.0.1 --port 8000 \
        --proxy-headers --forwarded-allow-ips 127.0.0.1

Beim allerersten Start wird ein Admin-Konto angelegt und das Passwort
einmalig auf der Konsole ausgegeben.

Datenablage (Standard: ./daten, ueberschreibbar per CHATTY_DATA):
    daten/benutzer.json       Konten inkl. Passwort-Hash
    daten/einladungen.json    offene Einladungs-Token
    daten/nachrichten/JJJJ-MM.jsonl   eine JSON-Zeile pro Nachricht
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, RedirectResponse

log = logging.getLogger("chatty")

# --------------------------------------------------------------------------
# Konfiguration
# --------------------------------------------------------------------------

BASIS = Path(__file__).resolve().parent
DATEN = Path(os.environ.get("CHATTY_DATA", BASIS / "daten"))

BENUTZER_DATEI = DATEN / "benutzer.json"
EINLADUNGS_DATEI = DATEN / "einladungen.json"
NACHRICHTEN_DIR = DATEN / "nachrichten"

SESSION_COOKIE = "chatty_sid"
SESSION_DAUER = 30 * 24 * 3600        # 30 Tage
EINLADUNG_DAUER = 7 * 24 * 3600       # 7 Tage
VERLAUF_LAENGE = 200                  # Nachrichten, die Neuverbundene sehen
MAX_TEXT = 2000                       # Zeichen pro Nachricht
PING_INTERVALL = 25                   # Sekunden, haelt NAT-Tabellen offen

NAME_REGEX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{1,23}$")

# scrypt aus hashlib: n=2^14, r=8, p=1 braucht ~16 MB und einen Sekundenbruchteil
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def jetzt() -> float:
    return time.time()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Passwoerter
# --------------------------------------------------------------------------

def passwort_hashen(passwort: str) -> str:
    salz = secrets.token_bytes(16)
    dk = hashlib.scrypt(passwort.encode("utf-8"), salt=salz, n=SCRYPT_N,
                        r=SCRYPT_R, p=SCRYPT_P, dklen=32, maxmem=64 * 1024 * 1024)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salz.hex()}${dk.hex()}"


def passwort_pruefen(passwort: str, gespeichert: str) -> bool:
    try:
        art, n, r, p, salz_hex, dk_hex = gespeichert.split("$")
        if art != "scrypt":
            return False
        dk = hashlib.scrypt(passwort.encode("utf-8"), salt=bytes.fromhex(salz_hex),
                            n=int(n), r=int(r), p=int(p), dklen=len(dk_hex) // 2,
                            maxmem=64 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), dk_hex)


# --------------------------------------------------------------------------
# Ablage
# --------------------------------------------------------------------------

def atomar_schreiben(pfad: Path, text: str) -> None:
    """Erst in eine Temporaerdatei, dann umbenennen - os.replace ist atomar."""
    pfad.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(pfad.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, pfad)
        os.chmod(pfad, 0o600)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Ablage:
    """Benutzer und Einladungen im Speicher, Nachrichten als JSONL angehaengt."""

    def __init__(self) -> None:
        self.benutzer: dict[str, dict] = {}
        self.einladungen: dict[str, dict] = {}
        self.verlauf: deque[dict] = deque(maxlen=VERLAUF_LAENGE)
        self._lock = asyncio.Lock()

    # -- Laden ------------------------------------------------------------

    def laden(self) -> None:
        DATEN.mkdir(parents=True, exist_ok=True)
        NACHRICHTEN_DIR.mkdir(parents=True, exist_ok=True)
        self.benutzer = self._json_laden(BENUTZER_DATEI)
        self.einladungen = self._json_laden(EINLADUNGS_DATEI)
        self._verlauf_laden()
        self._einladungen_aufraeumen()

    @staticmethod
    def _json_laden(pfad: Path) -> dict:
        if not pfad.exists():
            return {}
        try:
            return json.loads(pfad.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            raise SystemExit(f"{pfad} ist unlesbar ({e}). Bitte pruefen oder aus dem Backup holen.")

    def _monatsdatei(self, ts: float | None = None) -> Path:
        d = datetime.fromtimestamp(ts or jetzt(), timezone.utc)
        return NACHRICHTEN_DIR / f"{d:%Y-%m}.jsonl"

    def _verlauf_laden(self) -> None:
        dateien = sorted(NACHRICHTEN_DIR.glob("*.jsonl"))[-2:]
        zeilen: list[dict] = []
        for datei in dateien:
            with datei.open(encoding="utf-8") as f:
                for zeile in f:
                    zeile = zeile.strip()
                    if not zeile:
                        continue
                    try:
                        zeilen.append(json.loads(zeile))
                    except json.JSONDecodeError:
                        continue  # abgebrochene letzte Zeile nach Stromausfall
        self.verlauf.extend(zeilen[-VERLAUF_LAENGE:])

    # -- Schreiben --------------------------------------------------------

    async def benutzer_sichern(self) -> None:
        async with self._lock:
            text = json.dumps(self.benutzer, ensure_ascii=False, indent=2)
            await asyncio.to_thread(atomar_schreiben, BENUTZER_DATEI, text)

    async def einladungen_sichern(self) -> None:
        async with self._lock:
            text = json.dumps(self.einladungen, ensure_ascii=False, indent=2)
            await asyncio.to_thread(atomar_schreiben, EINLADUNGS_DATEI, text)

    async def nachricht_anhaengen(self, nachricht: dict) -> None:
        self.verlauf.append(nachricht)
        zeile = json.dumps(nachricht, ensure_ascii=False) + "\n"
        pfad = self._monatsdatei(nachricht["ts"])
        async with self._lock:
            await asyncio.to_thread(self._anhaengen, pfad, zeile)

    @staticmethod
    def _anhaengen(pfad: Path, zeile: str) -> None:
        with pfad.open("a", encoding="utf-8") as f:
            f.write(zeile)

    # -- Einladungen ------------------------------------------------------

    def _einladungen_aufraeumen(self) -> bool:
        alt = len(self.einladungen)
        self.einladungen = {t: e for t, e in self.einladungen.items() if e["gueltig_bis"] > jetzt()}
        return len(self.einladungen) != alt


ablage = Ablage()


# --------------------------------------------------------------------------
# Sitzungen (nur im Speicher - nach Neustart muss man sich neu anmelden)
# --------------------------------------------------------------------------

sitzungen: dict[str, dict] = {}


def sitzung_anlegen(name: str) -> str:
    token = secrets.token_urlsafe(32)
    sitzungen[token] = {"benutzer": name, "gueltig_bis": jetzt() + SESSION_DAUER}
    return token


def sitzung_benutzer(request_or_ws) -> dict | None:
    token = request_or_ws.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    s = sitzungen.get(token)
    if not s or s["gueltig_bis"] < jetzt():
        sitzungen.pop(token, None)
        return None
    konto = ablage.benutzer.get(s["benutzer"])
    if not konto or konto.get("gesperrt"):
        return None
    return {"name": s["benutzer"], **konto}


def sitzungen_beenden(name: str) -> None:
    for token in [t for t, s in sitzungen.items() if s["benutzer"] == name]:
        del sitzungen[token]


def cookie_setzen(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, token,
        max_age=SESSION_DAUER,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/",
    )


def anmeldung_noetig(request: Request) -> dict:
    benutzer = sitzung_benutzer(request)
    if not benutzer:
        raise HTTPException(401, "Nicht angemeldet.")
    return benutzer


def admin_noetig(request: Request) -> dict:
    benutzer = anmeldung_noetig(request)
    if not benutzer.get("admin"):
        raise HTTPException(403, "Dafuer brauchst du Adminrechte.")
    return benutzer


# --------------------------------------------------------------------------
# Anmeldebremse pro IP
# --------------------------------------------------------------------------

fehlversuche: dict[str, dict] = {}


def bremse_pruefen(ip: str) -> float:
    eintrag = fehlversuche.get(ip)
    if not eintrag:
        return 0.0
    if jetzt() - eintrag["letzter"] > 900:
        del fehlversuche[ip]
        return 0.0
    return max(0.0, eintrag["sperre_bis"] - jetzt())


def fehlversuch_zaehlen(ip: str) -> None:
    eintrag = fehlversuche.setdefault(ip, {"anzahl": 0, "letzter": 0.0, "sperre_bis": 0.0})
    eintrag["anzahl"] += 1
    eintrag["letzter"] = jetzt()
    if eintrag["anzahl"] >= 5:
        eintrag["sperre_bis"] = jetzt() + min(2 ** (eintrag["anzahl"] - 4), 300)


def bremse_loesen(ip: str) -> None:
    fehlversuche.pop(ip, None)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unbekannt"


# --------------------------------------------------------------------------
# WebSocket-Verteiler
# --------------------------------------------------------------------------

class Verteiler:
    def __init__(self) -> None:
        self.verbindungen: dict[WebSocket, str] = {}

    def namen(self) -> list[str]:
        return sorted(set(self.verbindungen.values()))

    async def anmelden(self, ws: WebSocket, name: str) -> None:
        self.verbindungen[ws] = name

    async def abmelden(self, ws: WebSocket) -> None:
        self.verbindungen.pop(ws, None)

    async def senden(self, ws: WebSocket, nutzlast: dict) -> bool:
        try:
            await ws.send_text(json.dumps(nutzlast, ensure_ascii=False))
            return True
        except Exception:
            return False

    async def verteilen(self, nutzlast: dict) -> None:
        text = json.dumps(nutzlast, ensure_ascii=False)
        tot = []
        for ws in list(self.verbindungen):
            try:
                await ws.send_text(text)
            except Exception:
                tot.append(ws)
        for ws in tot:
            self.verbindungen.pop(ws, None)

    async def anwesende_melden(self) -> None:
        await self.verteilen({"typ": "anwesende", "namen": self.namen()})

    async def rauswerfen(self, name: str) -> None:
        for ws in [w for w, n in self.verbindungen.items() if n == name]:
            self.verbindungen.pop(ws, None)
            try:
                await ws.close(code=4401)
            except Exception:
                pass


verteiler = Verteiler()


# --------------------------------------------------------------------------
# App
# --------------------------------------------------------------------------

app = FastAPI(title="chatty")


@app.on_event("startup")
async def start() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ablage.laden()
    if not ablage.benutzer:
        passwort = secrets.token_urlsafe(12)
        ablage.benutzer["admin"] = {
            "hash": passwort_hashen(passwort),
            "admin": True,
            "gesperrt": False,
            "angelegt": iso(jetzt()),
        }
        await ablage.benutzer_sichern()
        log.warning("=" * 62)
        log.warning("Erster Start. Adminkonto angelegt:")
        log.warning("    Benutzer: admin")
        log.warning("    Passwort: %s", passwort)
        log.warning("Bitte gleich nach dem Anmelden aendern.")
        log.warning("=" * 62)
    asyncio.create_task(herzschlag())


async def herzschlag() -> None:
    """Haelt Verbindungen durch NAT und Proxys offen."""
    while True:
        await asyncio.sleep(PING_INTERVALL)
        await verteiler.verteilen({"typ": "ping", "ts": jetzt()})


def seite(name: str) -> HTMLResponse:
    return HTMLResponse(SEITEN[name])


# -- Seiten ----------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def wurzel(request: Request):
    return RedirectResponse("/chat" if sitzung_benutzer(request) else "/anmelden", 302)


@app.get("/anmelden", response_class=HTMLResponse)
async def seite_anmelden(request: Request):
    if sitzung_benutzer(request):
        return RedirectResponse("/chat", 302)
    return seite("anmelden.html")


@app.get("/einladung/{token}", response_class=HTMLResponse)
async def seite_einladung(token: str):
    return seite("anmelden.html")


@app.get("/chat", response_class=HTMLResponse)
async def seite_chat(request: Request):
    if not sitzung_benutzer(request):
        return RedirectResponse("/anmelden", 302)
    return seite("chat.html")


@app.get("/verwaltung", response_class=HTMLResponse)
async def seite_verwaltung(request: Request):
    benutzer = sitzung_benutzer(request)
    if not benutzer:
        return RedirectResponse("/anmelden", 302)
    if not benutzer.get("admin"):
        raise HTTPException(403, "Dafuer brauchst du Adminrechte.")
    return seite("verwaltung.html")


# -- Anmeldung -------------------------------------------------------------

@app.post("/api/anmelden")
async def api_anmelden(request: Request, response: Response):
    ip = client_ip(request)
    rest = bremse_pruefen(ip)
    if rest > 0:
        raise HTTPException(429, f"Zu viele Fehlversuche. Bitte {int(rest) + 1} Sekunden warten.")

    daten = await request.json()
    name = str(daten.get("benutzer", "")).strip()
    passwort = str(daten.get("passwort", ""))

    konto = ablage.benutzer.get(name)
    gueltig = bool(konto) and passwort_pruefen(passwort, konto["hash"])
    if not gueltig or konto.get("gesperrt"):
        fehlversuch_zaehlen(ip)
        await asyncio.sleep(0.5)
        # Bewusst dieselbe Meldung, egal ob Name oder Passwort falsch war.
        raise HTTPException(401, "Benutzername oder Passwort stimmt nicht.")

    bremse_loesen(ip)
    konto["zuletzt"] = iso(jetzt())
    await ablage.benutzer_sichern()
    cookie_setzen(response, request, sitzung_anlegen(name))
    return {"benutzer": name, "admin": bool(konto.get("admin"))}


@app.post("/api/abmelden")
async def api_abmelden(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        sitzungen.pop(token, None)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/ich")
async def api_ich(request: Request):
    benutzer = anmeldung_noetig(request)
    return {"benutzer": benutzer["name"], "admin": bool(benutzer.get("admin"))}


@app.post("/api/passwort")
async def api_passwort(request: Request):
    benutzer = anmeldung_noetig(request)
    daten = await request.json()
    alt = str(daten.get("alt", ""))
    neu = str(daten.get("neu", ""))
    konto = ablage.benutzer[benutzer["name"]]
    if not passwort_pruefen(alt, konto["hash"]):
        await asyncio.sleep(0.5)
        raise HTTPException(401, "Das bisherige Passwort stimmt nicht.")
    if len(neu) < 8:
        raise HTTPException(400, "Das neue Passwort braucht mindestens 8 Zeichen.")
    konto["hash"] = passwort_hashen(neu)
    await ablage.benutzer_sichern()
    return {"ok": True}


# -- Einladungen -----------------------------------------------------------

@app.get("/api/einladung/{token}")
async def api_einladung_pruefen(token: str):
    eintrag = ablage.einladungen.get(token)
    if not eintrag or eintrag["gueltig_bis"] < jetzt():
        raise HTTPException(404, "Diese Einladung ist abgelaufen oder wurde schon benutzt.")
    return {"gueltig_bis": iso(eintrag["gueltig_bis"]), "von": eintrag["von"]}


@app.post("/api/einladung/{token}")
async def api_einladung_einloesen(token: str, request: Request, response: Response):
    eintrag = ablage.einladungen.get(token)
    if not eintrag or eintrag["gueltig_bis"] < jetzt():
        raise HTTPException(404, "Diese Einladung ist abgelaufen oder wurde schon benutzt.")

    daten = await request.json()
    name = str(daten.get("benutzer", "")).strip()
    passwort = str(daten.get("passwort", ""))

    if not NAME_REGEX.match(name):
        raise HTTPException(400, "Der Name darf 2 bis 24 Zeichen haben: Buchstaben, Ziffern, . _ -")
    if name in ablage.benutzer:
        raise HTTPException(409, "Diesen Namen gibt es schon. Bitte einen anderen waehlen.")
    if len(passwort) < 8:
        raise HTTPException(400, "Das Passwort braucht mindestens 8 Zeichen.")

    ablage.benutzer[name] = {
        "hash": passwort_hashen(passwort),
        "admin": False,
        "gesperrt": False,
        "angelegt": iso(jetzt()),
        "eingeladen_von": eintrag["von"],
    }
    del ablage.einladungen[token]
    await ablage.benutzer_sichern()
    await ablage.einladungen_sichern()
    cookie_setzen(response, request, sitzung_anlegen(name))
    return {"benutzer": name, "admin": False}


# -- Verwaltung ------------------------------------------------------------

@app.get("/api/verwaltung/benutzer")
async def api_benutzer_liste(request: Request):
    admin_noetig(request)
    aktive = set(verteiler.namen())
    return {
        "benutzer": [
            {
                "name": name,
                "admin": bool(k.get("admin")),
                "gesperrt": bool(k.get("gesperrt")),
                "angelegt": k.get("angelegt"),
                "zuletzt": k.get("zuletzt"),
                "online": name in aktive,
            }
            for name, k in sorted(ablage.benutzer.items())
        ]
    }


@app.post("/api/verwaltung/benutzer")
async def api_benutzer_anlegen(request: Request):
    admin_noetig(request)
    daten = await request.json()
    name = str(daten.get("benutzer", "")).strip()
    passwort = str(daten.get("passwort", "")) or secrets.token_urlsafe(9)

    if not NAME_REGEX.match(name):
        raise HTTPException(400, "Der Name darf 2 bis 24 Zeichen haben: Buchstaben, Ziffern, . _ -")
    if name in ablage.benutzer:
        raise HTTPException(409, "Diesen Namen gibt es schon.")
    if len(passwort) < 8:
        raise HTTPException(400, "Das Passwort braucht mindestens 8 Zeichen.")

    ablage.benutzer[name] = {
        "hash": passwort_hashen(passwort),
        "admin": bool(daten.get("admin")),
        "gesperrt": False,
        "angelegt": iso(jetzt()),
    }
    await ablage.benutzer_sichern()
    return {"benutzer": name, "passwort": passwort}


@app.post("/api/verwaltung/benutzer/{name}")
async def api_benutzer_aendern(name: str, request: Request):
    admin = admin_noetig(request)
    konto = ablage.benutzer.get(name)
    if not konto:
        raise HTTPException(404, "Dieses Konto gibt es nicht.")
    daten = await request.json()
    antwort: dict = {"ok": True}

    if "gesperrt" in daten:
        if name == admin["name"] and daten["gesperrt"]:
            raise HTTPException(400, "Du kannst dich nicht selbst sperren.")
        konto["gesperrt"] = bool(daten["gesperrt"])
        if konto["gesperrt"]:
            sitzungen_beenden(name)
            await verteiler.rauswerfen(name)
            await verteiler.anwesende_melden()

    if "admin" in daten:
        if name == admin["name"] and not daten["admin"]:
            raise HTTPException(400, "Du kannst dir die Adminrechte nicht selbst entziehen.")
        konto["admin"] = bool(daten["admin"])

    if daten.get("passwort_neu"):
        passwort = secrets.token_urlsafe(9)
        konto["hash"] = passwort_hashen(passwort)
        sitzungen_beenden(name)
        await verteiler.rauswerfen(name)
        antwort["passwort"] = passwort

    await ablage.benutzer_sichern()
    return antwort


@app.delete("/api/verwaltung/benutzer/{name}")
async def api_benutzer_loeschen(name: str, request: Request):
    admin = admin_noetig(request)
    if name == admin["name"]:
        raise HTTPException(400, "Du kannst dein eigenes Konto nicht loeschen.")
    if name not in ablage.benutzer:
        raise HTTPException(404, "Dieses Konto gibt es nicht.")
    del ablage.benutzer[name]
    sitzungen_beenden(name)
    await verteiler.rauswerfen(name)
    await ablage.benutzer_sichern()
    await verteiler.anwesende_melden()
    return {"ok": True}


@app.get("/api/verwaltung/einladungen")
async def api_einladungen_liste(request: Request):
    admin_noetig(request)
    if ablage._einladungen_aufraeumen():
        await ablage.einladungen_sichern()
    return {
        "einladungen": [
            {"token": t, "von": e["von"], "gueltig_bis": iso(e["gueltig_bis"])}
            for t, e in sorted(ablage.einladungen.items(), key=lambda x: x[1]["gueltig_bis"])
        ]
    }


@app.post("/api/verwaltung/einladungen")
async def api_einladung_anlegen(request: Request):
    admin = admin_noetig(request)
    token = secrets.token_urlsafe(16)
    ablage.einladungen[token] = {
        "von": admin["name"],
        "angelegt": iso(jetzt()),
        "gueltig_bis": jetzt() + EINLADUNG_DAUER,
    }
    await ablage.einladungen_sichern()
    return {"token": token, "pfad": f"/einladung/{token}"}


@app.delete("/api/verwaltung/einladungen/{token}")
async def api_einladung_loeschen(token: str, request: Request):
    admin_noetig(request)
    if ablage.einladungen.pop(token, None) is None:
        raise HTTPException(404, "Diese Einladung gibt es nicht mehr.")
    await ablage.einladungen_sichern()
    return {"ok": True}


# -- Chat ------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_endpunkt(ws: WebSocket):
    # Der WebSocket-Handshake ist ein normaler HTTP-Request und bringt die
    # Cookies mit - die Sitzung laesst sich also vor accept() pruefen.
    benutzer = sitzung_benutzer(ws)
    if not benutzer:
        await ws.close(code=4401)
        return

    name = benutzer["name"]
    await ws.accept()
    await verteiler.anmelden(ws, name)
    await verteiler.senden(ws, {
        "typ": "verlauf",
        "benutzer": name,
        "nachrichten": list(ablage.verlauf),
    })
    await verteiler.anwesende_melden()
    log.info("%s verbunden (%d aktiv)", name, len(verteiler.verbindungen))

    try:
        while True:
            roh = await ws.receive_text()
            try:
                eingang = json.loads(roh)
            except json.JSONDecodeError:
                continue

            if eingang.get("typ") == "pong":
                continue

            if eingang.get("typ") != "nachricht":
                continue

            # Sperrung oder Loeschung waehrend der Verbindung greift sofort.
            konto = ablage.benutzer.get(name)
            if not konto or konto.get("gesperrt"):
                await ws.close(code=4401)
                break

            text = str(eingang.get("text", "")).strip()
            if not text:
                continue
            if len(text) > MAX_TEXT:
                text = text[:MAX_TEXT]

            nachricht = {
                "id": secrets.token_hex(8),
                "ts": jetzt(),
                "von": name,
                "text": text,
            }
            await ablage.nachricht_anhaengen(nachricht)
            await verteiler.verteilen({"typ": "nachricht", **nachricht})

    except WebSocketDisconnect:
        pass
    except Exception as e:
        log.info("Verbindung von %s beendet: %s", name, e)
    finally:
        await verteiler.abmelden(ws)
        await verteiler.anwesende_melden()
        log.info("%s getrennt (%d aktiv)", name, len(verteiler.verbindungen))


# --------------------------------------------------------------------------
# Die Browserseiten
# --------------------------------------------------------------------------

SEITE_ANMELDEN = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>chatty</title>
<style>
  :root {
    --papier: #edf0ee;
    --flaeche: #ffffff;
    --tinte: #1a2027;
    --gedaempft: #6b7671;
    --rand: #d3d9d4;
    --akzent: #1f6f5c;
    --warn: #9c3b2e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 1.5rem;
    background: var(--papier);
    color: var(--tinte);
    font: 400 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  main {
    width: 100%;
    max-width: 23rem;
    background: var(--flaeche);
    border: 1px solid var(--rand);
    border-radius: 3px;
    padding: 2rem 1.75rem 1.75rem;
  }
  h1 { margin: 0; font-size: 1.5rem; font-weight: 600; letter-spacing: -0.01em; }
  h1 + p { margin: 0.35rem 0 1.75rem; color: var(--gedaempft); font-size: 0.9rem; }
  label { display: block; margin-bottom: 1rem; font-size: 0.85rem; color: var(--gedaempft); }
  input {
    display: block;
    width: 100%;
    margin-top: 0.3rem;
    padding: 0.6rem 0.7rem;
    font: inherit;
    color: var(--tinte);
    background: var(--papier);
    border: 1px solid var(--rand);
    border-radius: 2px;
  }
  input:focus-visible { outline: 2px solid var(--akzent); outline-offset: 1px; }
  button {
    width: 100%;
    padding: 0.65rem;
    font: 500 1rem/1 inherit;
    color: #fff;
    background: var(--akzent);
    border: 0;
    border-radius: 2px;
    cursor: pointer;
  }
  button:hover { background: #1a5e4e; }
  button:disabled { opacity: 0.5; cursor: default; }
  button:focus-visible { outline: 2px solid var(--tinte); outline-offset: 2px; }
  .hinweis {
    margin: 0 0 1rem;
    padding: 0.6rem 0.7rem;
    font-size: 0.88rem;
    border-left: 3px solid var(--warn);
    background: #f8eceb;
    color: var(--warn);
  }
  .hinweis[hidden] { display: none; }
</style>
</head>
<body>
<main>
  <h1 id="titel">Anmelden</h1>
  <p id="untertitel">Bitte melde dich mit deinem Konto an.</p>

  <p class="hinweis" id="hinweis" role="alert" hidden></p>

  <form id="formular" autocomplete="on">
    <label>Benutzername
      <input id="benutzer" name="username" autocomplete="username" required autofocus>
    </label>
    <label>Passwort
      <input id="passwort" name="password" type="password" autocomplete="current-password" required>
    </label>
    <label id="feld-wiederholung" hidden>Passwort wiederholen
      <input id="wiederholung" type="password" autocomplete="new-password">
    </label>
    <button id="knopf" type="submit">Anmelden</button>
  </form>
</main>

<script>
(() => {
  const treffer = location.pathname.match(/^\/einladung\/([^/]+)$/);
  const token = treffer ? treffer[1] : null;
  const hinweis = document.getElementById("hinweis");
  const knopf = document.getElementById("knopf");
  const felder = {
    benutzer: document.getElementById("benutzer"),
    passwort: document.getElementById("passwort"),
    wiederholung: document.getElementById("wiederholung"),
  };

  function melden(text) {
    hinweis.textContent = text;
    hinweis.hidden = !text;
  }

  if (token) {
    document.getElementById("titel").textContent = "Konto einrichten";
    document.getElementById("untertitel").textContent =
      "Du bist eingeladen. Such dir einen Namen und ein Passwort aus.";
    document.getElementById("feld-wiederholung").hidden = false;
    felder.wiederholung.required = true;
    felder.passwort.autocomplete = "new-password";
    knopf.textContent = "Konto einrichten";

    fetch("/api/einladung/" + encodeURIComponent(token))
      .then(async (a) => {
        if (!a.ok) {
          melden((await a.json()).detail);
          knopf.disabled = true;
          document.getElementById("untertitel").textContent =
            "Frag denjenigen, der dich eingeladen hat, nach einem neuen Link.";
        }
      })
      .catch(() => melden("Der Server antwortet gerade nicht."));
  }

  document.getElementById("formular").addEventListener("submit", async (e) => {
    e.preventDefault();
    melden("");

    if (token && felder.passwort.value !== felder.wiederholung.value) {
      melden("Die beiden Passwörter sind nicht gleich.");
      return;
    }

    knopf.disabled = true;
    const ziel = token ? "/api/einladung/" + encodeURIComponent(token) : "/api/anmelden";
    try {
      const antwort = await fetch(ziel, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          benutzer: felder.benutzer.value.trim(),
          passwort: felder.passwort.value,
        }),
      });
      if (antwort.ok) {
        location.href = "/chat";
        return;
      }
      const fehler = await antwort.json().catch(() => ({}));
      melden(fehler.detail || "Das hat nicht geklappt.");
    } catch {
      melden("Keine Verbindung zum Server.");
    }
    knopf.disabled = false;
  });
})();
</script>
</body>
</html>
"""

SEITE_CHAT = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>chatty</title>
<style>
  :root {
    --papier: #edf0ee;
    --flaeche: #ffffff;
    --tinte: #1a2027;
    --gedaempft: #6b7671;
    --rand: #d3d9d4;
    --akzent: #1f6f5c;
    --warn: #9c3b2e;
    --spalte: 7.5rem;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    display: flex;
    flex-direction: column;
    background: var(--papier);
    color: var(--tinte);
    font: 400 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }

  header {
    display: flex;
    align-items: baseline;
    gap: 0.75rem;
    padding: 0.7rem 1rem;
    background: var(--flaeche);
    border-bottom: 1px solid var(--rand);
  }
  header h1 { margin: 0; font-size: 1rem; font-weight: 600; }
  #zustand { font-size: 0.82rem; color: var(--gedaempft); }
  #zustand.getrennt { color: var(--warn); }
  header nav { margin-left: auto; display: flex; gap: 0.9rem; font-size: 0.85rem; }
  header nav a, header nav button {
    padding: 0;
    font: inherit;
    color: var(--gedaempft);
    background: none;
    border: 0;
    text-decoration: none;
    cursor: pointer;
  }
  header nav a:hover, header nav button:hover { color: var(--akzent); }

  #anwesende {
    padding: 0.4rem 1rem;
    font-size: 0.82rem;
    color: var(--gedaempft);
    background: var(--flaeche);
    border-bottom: 1px solid var(--rand);
    overflow-x: auto;
    white-space: nowrap;
  }

  #verlauf {
    flex: 1;
    overflow-y: auto;
    padding: 1.25rem 1rem 1.5rem;
  }
  .zeile {
    display: grid;
    grid-template-columns: var(--spalte) 1fr;
    gap: 0.9rem;
    padding: 0.1rem 0;
    max-width: 58rem;
  }
  .zeile + .zeile.neuerAbsender { margin-top: 0.85rem; }
  .absender {
    text-align: right;
    font-weight: 600;
    font-size: 0.9rem;
    color: var(--akzent);
    padding-top: 0.08rem;
    overflow-wrap: anywhere;
  }
  .zeile.selbst .absender { color: var(--tinte); }
  .text { white-space: pre-wrap; overflow-wrap: anywhere; }
  .zeit {
    font-size: 0.72rem;
    color: var(--gedaempft);
    visibility: hidden;
    margin-left: 0.5rem;
  }
  .zeile:hover .zeit { visibility: visible; }
  .tagestrenner {
    max-width: 58rem;
    margin: 1.5rem 0 0.9rem;
    padding-left: calc(var(--spalte) + 0.9rem);
    font-size: 0.78rem;
    color: var(--gedaempft);
    border-top: 1px solid var(--rand);
    padding-top: 0.4rem;
  }

  footer {
    padding: 0.75rem 1rem 1rem;
    background: var(--flaeche);
    border-top: 1px solid var(--rand);
  }
  #eingabebereich { display: flex; gap: 0.6rem; max-width: 58rem; align-items: flex-end; }
  textarea {
    flex: 1;
    resize: none;
    min-height: 2.6rem;
    max-height: 9rem;
    padding: 0.55rem 0.7rem;
    font: inherit;
    color: var(--tinte);
    background: var(--papier);
    border: 1px solid var(--rand);
    border-radius: 2px;
  }
  textarea:focus-visible { outline: 2px solid var(--akzent); outline-offset: 1px; }
  #senden {
    padding: 0.6rem 1.1rem;
    font: 500 1rem/1.4 inherit;
    color: #fff;
    background: var(--akzent);
    border: 0;
    border-radius: 2px;
    cursor: pointer;
  }
  #senden:hover { background: #1a5e4e; }
  #senden:disabled { opacity: 0.5; cursor: default; }

  dialog {
    padding: 1.5rem;
    border: 1px solid var(--rand);
    border-radius: 3px;
    background: var(--flaeche);
    color: var(--tinte);
    max-width: 21rem;
    width: 100%;
  }
  dialog::backdrop { background: rgba(26, 32, 39, 0.35); }
  dialog h2 { margin: 0 0 1.1rem; font-size: 1.05rem; }
  dialog label { display: block; margin-bottom: 0.9rem; font-size: 0.85rem; color: var(--gedaempft); }
  dialog input {
    display: block; width: 100%; margin-top: 0.3rem; padding: 0.5rem 0.6rem;
    font: inherit; background: var(--papier); border: 1px solid var(--rand); border-radius: 2px;
  }
  dialog .knoepfe { display: flex; gap: 0.6rem; justify-content: flex-end; }
  dialog button {
    padding: 0.5rem 0.9rem; font: 500 0.95rem/1.3 inherit; border-radius: 2px;
    border: 1px solid var(--rand); background: var(--flaeche); color: var(--tinte); cursor: pointer;
  }
  dialog button[value="ok"] { background: var(--akzent); border-color: var(--akzent); color: #fff; }
  .meldung { margin: 0 0 0.9rem; font-size: 0.85rem; color: var(--warn); }
  .meldung[hidden] { display: none; }
  .meldung.gut { color: var(--akzent); }

  @media (max-width: 34rem) {
    .zeile { grid-template-columns: 1fr; gap: 0; }
    .absender { text-align: left; margin-top: 0.5rem; }
    .tagestrenner { padding-left: 0; }
  }
</style>
</head>
<body>
<header>
  <h1>chatty</h1>
  <span id="zustand">verbinde …</span>
  <nav>
    <a id="verwaltung" href="/verwaltung" hidden>Verwaltung</a>
    <button type="button" id="passwortKnopf">Passwort</button>
    <button type="button" id="abmelden">Abmelden</button>
  </nav>
</header>

<div id="anwesende">niemand da</div>

<div id="verlauf" role="log" aria-live="polite"></div>

<footer>
  <div id="eingabebereich">
    <textarea id="eingabe" rows="1" placeholder="Nachricht schreiben – Enter sendet, Umschalt+Enter macht eine neue Zeile" disabled></textarea>
    <button id="senden" type="button" disabled>Senden</button>
  </div>
</footer>

<dialog id="passwortDialog">
  <form method="dialog">
    <h2>Passwort ändern</h2>
    <p class="meldung" id="passwortMeldung" hidden></p>
    <label>Bisheriges Passwort
      <input type="password" id="pwAlt" autocomplete="current-password">
    </label>
    <label>Neues Passwort
      <input type="password" id="pwNeu" autocomplete="new-password">
    </label>
    <div class="knoepfe">
      <button value="abbruch" type="submit">Abbrechen</button>
      <button value="ok" type="button" id="pwSpeichern">Speichern</button>
    </div>
  </form>
</dialog>

<script>
(() => {
  const verlauf = document.getElementById("verlauf");
  const eingabe = document.getElementById("eingabe");
  const sendenKnopf = document.getElementById("senden");
  const zustand = document.getElementById("zustand");
  const anwesende = document.getElementById("anwesende");

  let ws = null;
  let ichHeisse = null;
  let letzterAbsender = null;
  let letzterTag = null;
  let wartezeit = 1000;
  let absichtlichZu = false;

  const zeitFormat = new Intl.DateTimeFormat("de-DE", { hour: "2-digit", minute: "2-digit" });
  const tagFormat = new Intl.DateTimeFormat("de-DE", { weekday: "long", day: "numeric", month: "long" });

  function amEnde() {
    return verlauf.scrollHeight - verlauf.scrollTop - verlauf.clientHeight < 80;
  }

  function tagstrenner(datum) {
    const tag = datum.toDateString();
    if (tag === letzterTag) return;
    letzterTag = tag;
    letzterAbsender = null;
    const el = document.createElement("div");
    el.className = "tagestrenner";
    const heute = new Date().toDateString();
    el.textContent = tag === heute ? "Heute" : tagFormat.format(datum);
    verlauf.appendChild(el);
  }

  function nachrichtAnzeigen(m) {
    const unten = amEnde();
    const datum = new Date(m.ts * 1000);
    tagstrenner(datum);

    const zeile = document.createElement("div");
    zeile.className = "zeile";
    if (m.von === ichHeisse) zeile.classList.add("selbst");

    const absender = document.createElement("div");
    absender.className = "absender";
    if (m.von !== letzterAbsender) {
      // textContent, nie innerHTML - sonst waere jeder Name und jede
      // Nachricht ein Einfallstor fuer eingeschleustes HTML.
      absender.textContent = m.von;
      zeile.classList.add("neuerAbsender");
    }
    letzterAbsender = m.von;

    const text = document.createElement("div");
    text.className = "text";
    text.textContent = m.text;

    const zeit = document.createElement("span");
    zeit.className = "zeit";
    zeit.textContent = zeitFormat.format(datum);
    text.appendChild(zeit);

    zeile.append(absender, text);
    verlauf.appendChild(zeile);
    if (unten) verlauf.scrollTop = verlauf.scrollHeight;
  }

  function zustandSetzen(text, getrennt) {
    zustand.textContent = text;
    zustand.classList.toggle("getrennt", !!getrennt);
    eingabe.disabled = !!getrennt;
    sendenKnopf.disabled = !!getrennt;
  }

  function verbinden() {
    const protokoll = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(protokoll + "//" + location.host + "/ws");

    ws.onopen = () => {
      wartezeit = 1000;
      zustandSetzen("verbunden", false);
    };

    ws.onmessage = (e) => {
      let daten;
      try { daten = JSON.parse(e.data); } catch { return; }

      if (daten.typ === "ping") {
        ws.send(JSON.stringify({ typ: "pong" }));
      } else if (daten.typ === "verlauf") {
        ichHeisse = daten.benutzer;
        verlauf.textContent = "";
        letzterAbsender = null;
        letzterTag = null;
        daten.nachrichten.forEach(nachrichtAnzeigen);
        verlauf.scrollTop = verlauf.scrollHeight;
        eingabe.focus();
      } else if (daten.typ === "nachricht") {
        nachrichtAnzeigen(daten);
      } else if (daten.typ === "anwesende") {
        anwesende.textContent = daten.namen.length
          ? "Gerade da: " + daten.namen.join(", ")
          : "niemand da";
      }
    };

    ws.onclose = (e) => {
      if (absichtlichZu) return;
      if (e.code === 4401) {
        location.href = "/anmelden";
        return;
      }
      zustandSetzen("getrennt – neuer Versuch …", true);
      setTimeout(verbinden, wartezeit);
      wartezeit = Math.min(wartezeit * 2, 30000);
    };
  }

  function senden() {
    const text = eingabe.value.trim();
    if (!text || !ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ typ: "nachricht", text }));
    eingabe.value = "";
    eingabe.style.height = "auto";
    eingabe.focus();
  }

  eingabe.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      senden();
    }
  });
  eingabe.addEventListener("input", () => {
    eingabe.style.height = "auto";
    eingabe.style.height = Math.min(eingabe.scrollHeight, 144) + "px";
  });
  sendenKnopf.addEventListener("click", senden);

  document.getElementById("abmelden").addEventListener("click", async () => {
    absichtlichZu = true;
    if (ws) ws.close();
    await fetch("/api/abmelden", { method: "POST" });
    location.href = "/anmelden";
  });

  // Passwortwechsel
  const dialog = document.getElementById("passwortDialog");
  const meldung = document.getElementById("passwortMeldung");
  document.getElementById("passwortKnopf").addEventListener("click", () => {
    meldung.hidden = true;
    document.getElementById("pwAlt").value = "";
    document.getElementById("pwNeu").value = "";
    dialog.showModal();
  });
  document.getElementById("pwSpeichern").addEventListener("click", async () => {
    const antwort = await fetch("/api/passwort", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        alt: document.getElementById("pwAlt").value,
        neu: document.getElementById("pwNeu").value,
      }),
    });
    if (antwort.ok) {
      dialog.close();
      return;
    }
    const fehler = await antwort.json().catch(() => ({}));
    meldung.textContent = fehler.detail || "Das hat nicht geklappt.";
    meldung.classList.remove("gut");
    meldung.hidden = false;
  });

  fetch("/api/ich")
    .then((a) => (a.ok ? a.json() : Promise.reject()))
    .then((ich) => {
      if (ich.admin) document.getElementById("verwaltung").hidden = false;
    })
    .catch(() => {});

  verbinden();
})();
</script>
</body>
</html>
"""

SEITE_VERWALTUNG = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verwaltung – chatty</title>
<style>
  :root {
    --papier: #edf0ee;
    --flaeche: #ffffff;
    --tinte: #1a2027;
    --gedaempft: #6b7671;
    --rand: #d3d9d4;
    --akzent: #1f6f5c;
    --warn: #9c3b2e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 0 0 4rem;
    background: var(--papier);
    color: var(--tinte);
    font: 400 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  header {
    display: flex;
    align-items: baseline;
    gap: 0.75rem;
    padding: 0.7rem 1rem;
    background: var(--flaeche);
    border-bottom: 1px solid var(--rand);
  }
  header h1 { margin: 0; font-size: 1rem; font-weight: 600; }
  header a { margin-left: auto; font-size: 0.85rem; color: var(--gedaempft); text-decoration: none; }
  header a:hover { color: var(--akzent); }

  main { max-width: 52rem; margin: 0 auto; padding: 1.5rem 1rem; }
  section { margin-bottom: 2.5rem; }
  h2 { margin: 0 0 0.3rem; font-size: 1.1rem; font-weight: 600; }
  h2 + p { margin: 0 0 1rem; color: var(--gedaempft); font-size: 0.88rem; }

  table { width: 100%; border-collapse: collapse; background: var(--flaeche); border: 1px solid var(--rand); }
  th, td { padding: 0.55rem 0.7rem; text-align: left; border-bottom: 1px solid var(--rand); font-size: 0.9rem; }
  th { font-weight: 600; font-size: 0.8rem; color: var(--gedaempft); }
  tr:last-child td { border-bottom: 0; }
  td.aktionen { text-align: right; white-space: nowrap; }
  .gesperrt td:first-child { color: var(--gedaempft); text-decoration: line-through; }
  .punkt { display: inline-block; width: 0.5rem; height: 0.5rem; border-radius: 50%; background: var(--akzent); margin-right: 0.4rem; }
  .marke { font-size: 0.75rem; color: var(--akzent); border: 1px solid var(--akzent); border-radius: 2px; padding: 0.05rem 0.3rem; }

  button {
    padding: 0.35rem 0.6rem;
    margin-left: 0.3rem;
    font: 400 0.82rem/1.3 inherit;
    color: var(--tinte);
    background: var(--flaeche);
    border: 1px solid var(--rand);
    border-radius: 2px;
    cursor: pointer;
  }
  button:hover { border-color: var(--tinte); }
  button.gefahr { color: var(--warn); }
  button.gefahr:hover { border-color: var(--warn); }
  button.haupt { color: #fff; background: var(--akzent); border-color: var(--akzent); margin-left: 0; }
  button.haupt:hover { background: #1a5e4e; }

  form.reihe { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 1rem; }
  input[type=text], input[type=password] {
    padding: 0.45rem 0.6rem; font: inherit; font-size: 0.9rem;
    background: var(--flaeche); border: 1px solid var(--rand); border-radius: 2px; color: var(--tinte);
  }
  label.kasten { font-size: 0.85rem; color: var(--gedaempft); display: flex; align-items: center; gap: 0.3rem; }

  .notiz {
    margin: 0 0 1rem; padding: 0.7rem 0.8rem; font-size: 0.9rem;
    background: var(--flaeche); border-left: 3px solid var(--akzent);
    overflow-wrap: anywhere;
  }
  .notiz.fehler { border-left-color: var(--warn); color: var(--warn); }
  .notiz[hidden] { display: none; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }
  .leer { padding: 0.9rem; color: var(--gedaempft); font-size: 0.9rem; background: var(--flaeche); border: 1px solid var(--rand); }
</style>
</head>
<body>
<header>
  <h1>Verwaltung</h1>
  <a href="/chat">Zurück zum Chat</a>
</header>

<main>
  <p class="notiz" id="notiz" role="status" hidden></p>

  <section>
    <h2>Einladungen</h2>
    <p>Wer den Link öffnet, sucht sich Name und Passwort selbst aus. Jeder Link gilt sieben Tage und lässt sich genau einmal einlösen.</p>
    <button class="haupt" id="einladungNeu" type="button">Einladungslink erzeugen</button>
    <div id="einladungsliste" style="margin-top:1rem"></div>
  </section>

  <section>
    <h2>Konten</h2>
    <p>Konten direkt anlegen, wenn du das Passwort selbst weitergeben willst. Lässt du das Feld leer, würfelt der Server eins aus.</p>
    <form class="reihe" id="kontoFormular">
      <input type="text" id="neuName" placeholder="Benutzername" required>
      <input type="password" id="neuPasswort" placeholder="Passwort (optional)">
      <label class="kasten"><input type="checkbox" id="neuAdmin"> Adminrechte</label>
      <button class="haupt" type="submit">Konto anlegen</button>
    </form>
    <div id="benutzerliste"></div>
  </section>
</main>

<script>
(() => {
  const notiz = document.getElementById("notiz");

  function melden(text, fehler) {
    notiz.textContent = text;
    notiz.classList.toggle("fehler", !!fehler);
    notiz.hidden = !text;
    if (text) notiz.scrollIntoView({ block: "nearest" });
  }

  async function ruf(pfad, optionen) {
    const antwort = await fetch(pfad, optionen);
    if (antwort.status === 401) { location.href = "/anmelden"; throw new Error("abgemeldet"); }
    const daten = await antwort.json().catch(() => ({}));
    if (!antwort.ok) throw new Error(daten.detail || "Das hat nicht geklappt.");
    return daten;
  }

  function zelle(reihe, inhalt) {
    const td = document.createElement("td");
    if (typeof inhalt === "string") td.textContent = inhalt;
    else if (inhalt) td.appendChild(inhalt);
    reihe.appendChild(td);
    return td;
  }

  function knopf(text, gefahr, handler) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = text;
    if (gefahr) b.className = "gefahr";
    b.addEventListener("click", handler);
    return b;
  }

  function datumKurz(wert) {
    if (!wert) return "–";
    return new Date(wert).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "2-digit" });
  }

  // -- Benutzer ------------------------------------------------------------

  async function benutzerLaden() {
    const ziel = document.getElementById("benutzerliste");
    ziel.textContent = "";
    const { benutzer } = await ruf("/api/verwaltung/benutzer");

    const tabelle = document.createElement("table");
    const kopf = document.createElement("tr");
    ["Name", "Angelegt", "Zuletzt da", ""].forEach((t) => {
      const th = document.createElement("th");
      th.textContent = t;
      kopf.appendChild(th);
    });
    tabelle.appendChild(kopf);

    for (const b of benutzer) {
      const reihe = document.createElement("tr");
      if (b.gesperrt) reihe.classList.add("gesperrt");

      const namensZelle = document.createElement("td");
      if (b.online) {
        const punkt = document.createElement("span");
        punkt.className = "punkt";
        punkt.title = "gerade im Chat";
        namensZelle.appendChild(punkt);
      }
      namensZelle.appendChild(document.createTextNode(b.name));
      if (b.admin) {
        const marke = document.createElement("span");
        marke.className = "marke";
        marke.textContent = "Admin";
        namensZelle.appendChild(document.createTextNode(" "));
        namensZelle.appendChild(marke);
      }
      reihe.appendChild(namensZelle);

      zelle(reihe, datumKurz(b.angelegt));
      zelle(reihe, datumKurz(b.zuletzt));

      const aktionen = document.createElement("td");
      aktionen.className = "aktionen";

      aktionen.appendChild(knopf(b.gesperrt ? "Entsperren" : "Sperren", !b.gesperrt, async () => {
        try {
          await ruf("/api/verwaltung/benutzer/" + encodeURIComponent(b.name), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ gesperrt: !b.gesperrt }),
          });
          melden(b.name + (b.gesperrt ? " ist wieder freigeschaltet." : " ist gesperrt."));
          benutzerLaden();
        } catch (e) { melden(e.message, true); }
      }));

      aktionen.appendChild(knopf("Passwort zurücksetzen", false, async () => {
        try {
          const daten = await ruf("/api/verwaltung/benutzer/" + encodeURIComponent(b.name), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ passwort_neu: true }),
          });
          melden("Neues Passwort für " + b.name + ": " + daten.passwort + " – jetzt notieren, es wird nicht noch einmal angezeigt.");
          benutzerLaden();
        } catch (e) { melden(e.message, true); }
      }));

      aktionen.appendChild(knopf("Löschen", true, async () => {
        if (!confirm("Konto " + b.name + " wirklich löschen? Die geschriebenen Nachrichten bleiben erhalten.")) return;
        try {
          await ruf("/api/verwaltung/benutzer/" + encodeURIComponent(b.name), { method: "DELETE" });
          melden(b.name + " ist gelöscht.");
          benutzerLaden();
        } catch (e) { melden(e.message, true); }
      }));

      reihe.appendChild(aktionen);
      tabelle.appendChild(reihe);
    }
    ziel.appendChild(tabelle);
  }

  document.getElementById("kontoFormular").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("neuName").value.trim();
    const passwort = document.getElementById("neuPasswort").value;
    try {
      const daten = await ruf("/api/verwaltung/benutzer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ benutzer: name, passwort, admin: document.getElementById("neuAdmin").checked }),
      });
      melden("Konto " + daten.benutzer + " angelegt. Passwort: " + daten.passwort + " – jetzt notieren, es wird nicht noch einmal angezeigt.");
      e.target.reset();
      benutzerLaden();
    } catch (err) { melden(err.message, true); }
  });

  // -- Einladungen ---------------------------------------------------------

  async function einladungenLaden() {
    const ziel = document.getElementById("einladungsliste");
    ziel.textContent = "";
    const { einladungen } = await ruf("/api/verwaltung/einladungen");

    if (!einladungen.length) {
      const leer = document.createElement("div");
      leer.className = "leer";
      leer.textContent = "Gerade ist kein Einladungslink offen.";
      ziel.appendChild(leer);
      return;
    }

    const tabelle = document.createElement("table");
    const kopf = document.createElement("tr");
    ["Link", "Gültig bis", ""].forEach((t) => {
      const th = document.createElement("th");
      th.textContent = t;
      kopf.appendChild(th);
    });
    tabelle.appendChild(kopf);

    for (const e of einladungen) {
      const reihe = document.createElement("tr");
      const link = location.origin + "/einladung/" + e.token;

      const linkZelle = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = link;
      linkZelle.appendChild(code);
      reihe.appendChild(linkZelle);

      zelle(reihe, new Date(e.gueltig_bis).toLocaleDateString("de-DE"));

      const aktionen = document.createElement("td");
      aktionen.className = "aktionen";
      aktionen.appendChild(knopf("Kopieren", false, async () => {
        try {
          await navigator.clipboard.writeText(link);
          melden("Link kopiert.");
        } catch {
          melden("Kopieren ging nicht – bitte den Link von Hand markieren.", true);
        }
      }));
      aktionen.appendChild(knopf("Zurückziehen", true, async () => {
        try {
          await ruf("/api/verwaltung/einladungen/" + encodeURIComponent(e.token), { method: "DELETE" });
          melden("Einladung zurückgezogen.");
          einladungenLaden();
        } catch (err) { melden(err.message, true); }
      }));
      reihe.appendChild(aktionen);
      tabelle.appendChild(reihe);
    }
    ziel.appendChild(tabelle);
  }

  document.getElementById("einladungNeu").addEventListener("click", async () => {
    try {
      const daten = await ruf("/api/verwaltung/einladungen", { method: "POST" });
      melden("Einladungslink erzeugt: " + location.origin + daten.pfad);
      einladungenLaden();
    } catch (e) { melden(e.message, true); }
  });

  benutzerLaden().catch((e) => melden(e.message, true));
  einladungenLaden().catch((e) => melden(e.message, true));
})();
</script>
</body>
</html>
"""

SEITEN = {
    "anmelden.html": SEITE_ANMELDEN,
    "chat.html": SEITE_CHAT,
    "verwaltung.html": SEITE_VERWALTUNG,
}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("chatty:app", host="127.0.0.1", port=8000,
                proxy_headers=True, forwarded_allow_ips="127.0.0.1")
