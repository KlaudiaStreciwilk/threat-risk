"""Sprawdzenie domeny w publicznych bazach zagrożeń: ThreatFox, URLhaus (abuse.ch) i AlienVault OTX.

Zapytania trafiają WYŁĄCZNIE do tych baz (przez ich oficjalne API) – nie do badanej strony.
Wynik reputacji liczony jest tym samym wzorem co w src/risk/ioc_reputation.py.
"""
import os
from urllib.parse import urlparse

import pandas as pd
import requests
from dotenv import load_dotenv

from src.risk.ioc_reputation import (PEWNOSC_OTX, czy_ukarac, data, domena_glowna, ocen,
                                     popularne_domeny)

load_dotenv()

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/host/"
OTX_URL = "https://otx.alienvault.com/api/v1/indicators/{typ}/{wartosc}/general"
TIMEOUT = 20


def host_z_adresu(adres):
    adres = adres.strip()
    if "://" not in adres:
        adres = "https://" + adres
    return (urlparse(adres).hostname or "").lower()


# ============================ Zapytania do baz ============================
def threatfox(host):
    """Zgłoszenia domeny w ThreatFox -> lista słowników w formacie zgłoszeń z ioc_reputation."""
    r = requests.post(THREATFOX_URL, json={"query": "search_ioc", "search_term": host, "exact_match": True},
                      headers={"Auth-Key": os.getenv("ABUSECH_AUTH_KEY", "")}, timeout=TIMEOUT)
    r.raise_for_status()
    odp = r.json()
    if odp.get("query_status") != "ok" or not isinstance(odp.get("data"), list):
        return []
    wynik = []
    for z in odp["data"]:
        malware = z.get("malware_printable") or ""
        znane = bool(malware) and not malware.startswith("Unknown")
        wynik.append({
            "zrodlo": "ThreatFox", "report_id": f"TF-{z.get('id')}",
            "pewnosc": (z.get("confidence_level") or 0) / 100,
            "aktor": False, "malware": znane, "malware_nazwa": malware if znane else "",
            "data": z.get("last_seen") or z.get("first_seen"),
            "opis": z.get("threat_type_desc") or z.get("threat_type") or "",
            "link": f"https://threatfox.abuse.ch/ioc/{z.get('id')}/",
        })
    return wynik


def otx(host):
    """Raporty (pulsy) OTX, w których występuje domena."""
    typ = "domain" if host == domena_glowna(host) else "hostname"
    r = requests.get(OTX_URL.format(typ=typ, wartosc=host),
                     headers={"X-OTX-API-KEY": os.getenv("OTX_API_KEY", "")}, timeout=TIMEOUT)
    if r.status_code == 404:
        return [], []
    r.raise_for_status()
    odp = r.json()
    wynik = []
    for p in odp.get("pulse_info", {}).get("pulses", []):
        rodziny = [m.get("display_name", "") for m in p.get("malware_families", []) if isinstance(m, dict)]
        wynik.append({
            "zrodlo": "OTX", "report_id": f"OTX-{p.get('id')}", "pewnosc": PEWNOSC_OTX,
            "aktor": bool(p.get("adversary")), "malware": bool(rodziny),
            "malware_nazwa": rodziny[0] if rodziny else "",
            "data": p.get("modified") or p.get("created"),
            "opis": p.get("name", ""),
            "link": f"https://otx.alienvault.com/pulse/{p.get('id')}",
        })
    # OTX sam oznacza domeny znane jako legalne (np. z list najpopularniejszych stron)
    zaufanie = [v.get("name") or v.get("source") for v in odp.get("validation", []) if isinstance(v, dict)]
    return wynik, zaufanie


def urlhaus(host):
    """Czy z tej domeny rozsyłano malware (URLhaus) i czy jest na czarnych listach (Spamhaus DBL, SURBL)."""
    r = requests.post(URLHAUS_URL, data={"host": host},
                      headers={"Auth-Key": os.getenv("ABUSECH_AUTH_KEY", "")}, timeout=TIMEOUT)
    r.raise_for_status()
    odp = r.json()
    if odp.get("query_status") != "ok":
        return {"znaleziono": False, "adresy": 0, "aktywne": 0, "czarne_listy": [], "link": None}
    adresy = odp.get("urls") or []
    listy = [f"{nazwa}: {stan}" for nazwa, stan in (odp.get("blacklists") or {}).items()
             if stan and stan != "not listed"]
    return {
        "znaleziono": True,
        "adresy": int(odp.get("url_count") or len(adresy)),
        "aktywne": sum(a.get("url_status") == "online" for a in adresy),
        "czarne_listy": listy,
        "link": odp.get("urlhaus_reference"),
    }


# ============================ Reputacja ============================
def reputacja_z_zgloszen(host, zgloszenia, popularna):
    """Ten sam wzór co dla IoC w bazie. Zwraca None, gdy nikt nie zgłosił domeny."""
    if not zgloszenia:
        return None
    z = pd.DataFrame(zgloszenia)
    z["data"] = data(z["data"])
    wiersz = pd.DataFrame([{
        "value": host,
        "n_zgloszen": z["report_id"].nunique(),
        "n_zrodel": z["zrodlo"].nunique(),
        "pewnosc": z["pewnosc"].max(),
        "aktor": z["aktor"].any(),
        "malware": z["malware"].any(),
        "ostatnio": z["data"].max(),
        "popularna_domena": popularna,
    }])
    return ocen(wiersz).iloc[0].to_dict()


def sprawdz(adres, popularne=None):
    """Zbiera wyniki ze wszystkich baz. Błąd jednej bazy nie przerywa pozostałych."""
    host = host_z_adresu(adres)
    if popularne is None:
        popularne = popularne_domeny()
    wynik = {"host": host, "zgloszenia": [], "urlhaus": None, "otx_zaufanie": [], "bledy": {}}

    try:
        wynik["zgloszenia"] += threatfox(host)
    except Exception as e:  # noqa: BLE001 – pokazujemy błąd w panelu
        wynik["bledy"]["ThreatFox"] = str(e)
    try:
        pulsy, zaufanie = otx(host)
        wynik["zgloszenia"] += pulsy
        wynik["otx_zaufanie"] = zaufanie
    except Exception as e:  # noqa: BLE001
        wynik["bledy"]["OTX"] = str(e)
    try:
        wynik["urlhaus"] = urlhaus(host)
    except Exception as e:  # noqa: BLE001
        wynik["bledy"]["URLhaus"] = str(e)

    wynik["popularna_domena"] = czy_ukarac("DOMAIN", host, popularne)
    wynik["reputacja"] = reputacja_z_zgloszen(host, wynik["zgloszenia"], wynik["popularna_domena"])
    return wynik
