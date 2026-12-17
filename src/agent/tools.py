"""Narzędzia agenta: każde sprawdza stronę w innym źródle."""
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
import tldextract
from dotenv import load_dotenv
import json
from functools import lru_cache

from src.scan.bazy_publiczne import sprawdz
from src.scan.pasywna import analizuj
from src.risk.ioc_reputation import popularne_domeny

load_dotenv()
TIMEOUT = 15


def _host(adres: str) -> str:
    """'https://www.przyklad.pl/strona' -> 'www.przyklad.pl'"""
    if "://" not in adres:
        adres = "http://" + adres
    return (urlparse(adres).hostname or "").lower()


def _domena(adres: str) -> str:
    """'www.sklep.przyklad.pl' -> 'przyklad.pl'"""
    e = tldextract.extract(_host(adres))
    if not e.domain:      # adres sam jest końcówką domeny, np. gov.pl lub com.pl
        return e.suffix
    return f"{e.domain}.{e.suffix}" if e.suffix else e.domain


def sprawdz_dns(adres: str) -> dict:
    """Czy domena w ogóle istnieje i na jakie adresy IP wskazuje."""
    host = _host(adres)
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
        return {"host": host, "adresy_ip": ips}
    except socket.gaierror:
        return {"host": host, "blad": "domena nie istnieje albo nie ma adresu IP"}


def sprawdz_wiek_domeny(adres: str) -> dict:
    """Data rejestracji domeny z RDAP. Bardzo młode domeny to częsty sygnał phishingu."""
    domena = _domena(adres)
    try:
        r = requests.get(f"https://rdap.org/domain/{domena}", timeout=TIMEOUT)
        if r.status_code == 404:
            return {"domena": domena, "blad": "brak danych RDAP dla tej domeny"}
        r.raise_for_status()
        dane = r.json()
    except Exception as e:
        return {"domena": domena, "blad": str(e)}

    for ev in dane.get("events", []):
        if ev.get("eventAction") == "registration":
            data_rej = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            if data_rej.tzinfo is None:
                data_rej = data_rej.replace(tzinfo=timezone.utc)
            wiek = (datetime.now(timezone.utc) - data_rej).days
            return {"domena": domena,
                    "data_rejestracji": data_rej.date().isoformat(),
                    "wiek_dni": wiek}
    return {"domena": domena, "blad": "RDAP nie podaje daty rejestracji"}


def sprawdz_certyfikat(adres: str) -> dict:
    """Certyfikat HTTPS: czy jest poprawny, kto go wystawił, ile jest ważny."""
    host = _host(adres)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"host": host, "poprawny": False, "powod": e.verify_message}
    except Exception as e:
        return {"host": host, "blad": f"nie udało się połączyć przez HTTPS: {e}"}

    wystawca = dict(x[0] for x in cert["issuer"]).get("organizationName", "nieznany")
    od = ssl.cert_time_to_seconds(cert["notBefore"])
    do = ssl.cert_time_to_seconds(cert["notAfter"])
    teraz = datetime.now(timezone.utc).timestamp()
    return {"host": host, "poprawny": True, "wystawca": wystawca,
            "wiek_certyfikatu_dni": int((teraz - od) // 86400),
            "wazny_jeszcze_dni": int((do - teraz) // 86400)}

def _bezpieczne(dane):
    """Zamienia daty i inne nietypowe obiekty na tekst, żeby model mógł je odczytać."""
    return json.loads(json.dumps(dane, default=str, ensure_ascii=False))


@lru_cache(maxsize=1)
def _popularne():
    """Lista Tranco wczytywana tylko raz."""
    return popularne_domeny()


def sprawdz_bazy_zagrozen(adres: str) -> dict:
    """ThreatFox, URLhaus i OTX + nasza reputacja 0-100 + czy domena jest w Tranco."""
    try:
        b = sprawdz(adres, _popularne())
    except Exception as e:
        return {"adres": adres, "blad": str(e)}
    rep = b.get("reputacja")
    uh = b.get("urlhaus") or {}
    return _bezpieczne({
        "host": b.get("host"),
        "popularna_domena_tranco_top100k": bool(b.get("popularna_domena")),
        "reputacja_zagrozenia_0_100": round(rep["reputacja"], 1) if rep else 0,
        "poziom": rep["poziom"] if rep else "brak zgłoszeń",
        "liczba_zgloszen_threatfox_otx": len(b.get("zgloszenia", [])),
        "przyklady_zgloszen": [
            {k: z.get(k) for k in ("zrodlo", "data", "opis", "malware_nazwa")}
            for z in b.get("zgloszenia", [])[:5]
        ],
        "urlhaus_adresy_z_malware": uh.get("adresy", 0),
        "urlhaus_wciaz_aktywne": uh.get("aktywne", 0),
        "czarne_listy": uh.get("czarne_listy") or [],
        "otx_oznacza_jako_zaufana": sorted(set(filter(None, b.get("otx_zaufanie") or []))),
        "bledy_zrodel": b.get("bledy", {}),
    })


def analizuj_strone(adres: str) -> dict:
    """Pasywna analiza: nagłówki bezpieczeństwa, ciasteczka, formularze, technologie."""
    try:
        w = analizuj(adres)
    except Exception as e:
        return {"adres": adres, "blad": str(e)}
    if w.blad:
        return {"adres": adres, "blad": w.blad}
    return _bezpieczne({
        "adres_koncowy": w.adres_koncowy,
        "przekierowanie_na_inna_domene": _domena(adres) != _domena(w.adres_koncowy),
        "https": w.adres_koncowy.startswith("https://"),
        "kod_odpowiedzi": w.status,
        "ocena_konfiguracji_0_100": w.ocena,
        "problemy": [{"waga": p.waga, "kategoria": p.kategoria, "opis": p.opis} for p in w.problemy],
        "co_w_porzadku": list(w.zaliczone),
        "technologie": [f"{t.nazwa} {t.wersja or ''}".strip() for t in w.technologie],
    })


# Wszystkie narzędzia, z których może korzystać agent
NARZEDZIA = [sprawdz_dns, sprawdz_wiek_domeny, sprawdz_certyfikat,
             sprawdz_bazy_zagrozen, analizuj_strone]

if __name__ == "__main__":
    for strona in ["https://www.google.com", "https://expired.badssl.com"]:
        print("=" * 60)
        print(strona)
        for f in NARZEDZIA:
            print(f"  {f.__name__}: {json.dumps(f(strona), ensure_ascii=False)}")