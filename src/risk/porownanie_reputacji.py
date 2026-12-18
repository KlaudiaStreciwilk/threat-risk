"""Porównanie naszej reputacji wskaźników z niezależnymi serwisami: VirusTotal i AbuseIPDB.

Próbka: wskaźniki z bazy Neo4j (domeny i adresy IP) z trzech przedziałów naszej
reputacji (niska < 30, średnia 30–59, wysoka >= 60) oraz znane, legalne domeny,
dla których reputację liczymy na żywo tym samym algorytmem co w panelu.

Uruchomienie (baza Neo4j musi działać, klucze VT_API_KEY i ABUSEIPDB_API_KEY w .env):
    python -m src.risk.porownanie_reputacji            # po 12 wskaźników z każdego przedziału
    python -m src.risk.porownanie_reputacji --n 8      # mniejsza próbka

VirusTotal w darmowym planie przyjmuje 4 zapytania na minutę, dlatego skrypt robi
przerwy. Odpowiedzi zapisywane są w pliku, więc ponowne uruchomienie nie zużywa limitu.
"""
import argparse
import json
import os
import time
from pathlib import Path

import numpy as np
import pandas as pd
import requests
from dotenv import load_dotenv

KATALOG = Path(__file__).resolve().parents[2]
PROC_DIR = KATALOG / "data" / "processed"
FIG_DIR = KATALOG / "figures"
PLIK_PAMIECI = PROC_DIR / "porownanie_odpowiedzi.json"
TIMEOUT = 20
PRZERWA_VT = 15.5  # sekund między zapytaniami do VirusTotal (limit 4 na minutę)

PRZEDZIALY = [("niska (< 30)", 0, 30), ("średnia (30–59)", 30, 60), ("wysoka (>= 60)", 60, 101)]
LEGALNE = ["google.com", "wikipedia.org", "github.com", "microsoft.com", "amazon.com",
           "onet.pl", "wp.pl", "allegro.pl", "gov.pl", "prz.edu.pl"]

load_dotenv(KATALOG / ".env")


# ============================ Odczyt odpowiedzi serwisów ============================
def odczytaj_vt(odpowiedz: dict | None) -> dict:
    """Z odpowiedzi VirusTotal wyciąga liczbę silników uznających obiekt za złośliwy."""
    if not odpowiedz or "data" not in odpowiedz:
        return {"vt_zlosliwe": 0, "vt_podejrzane": 0, "vt_silnikow": 0, "vt_znany": False}
    staty = odpowiedz["data"]["attributes"].get("last_analysis_stats", {})
    return {"vt_zlosliwe": staty.get("malicious", 0),
            "vt_podejrzane": staty.get("suspicious", 0),
            "vt_silnikow": sum(staty.values()),
            "vt_znany": True}


def odczytaj_abuse(odpowiedz: dict | None) -> dict:
    """Z odpowiedzi AbuseIPDB wyciąga ocenę nadużyć 0–100 i liczbę zgłoszeń."""
    if not odpowiedz or "data" not in odpowiedz:
        return {"abuse_ocena": None, "abuse_zgloszen": None}
    d = odpowiedz["data"]
    return {"abuse_ocena": d.get("abuseConfidenceScore"), "abuse_zgloszen": d.get("totalReports")}


# ============================ Zapytania (z pamięcią odpowiedzi) ============================
class Pamiec:
    """Zapisuje odpowiedzi serwisów na dysku, żeby nie zużywać limitów przy ponownym uruchomieniu."""

    def __init__(self, plik=None):
        self.plik = plik or PLIK_PAMIECI
        self.dane = (json.loads(self.plik.read_text(encoding="utf-8"))
                     if self.plik.exists() else {})

    def get(self, klucz):
        return self.dane.get(klucz)

    def zapisz(self, klucz, wartosc):
        self.dane[klucz] = wartosc
        self.plik.parent.mkdir(parents=True, exist_ok=True)
        self.plik.write_text(json.dumps(self.dane, ensure_ascii=False), encoding="utf-8")


def zapytaj_vt(wartosc, typ, pamiec):
    klucz = f"vt|{wartosc}"
    if klucz in pamiec.dane:
        return pamiec.get(klucz), False
    rodzaj = "ip_addresses" if typ == "IP" else "domains"
    for proba in range(2):
        r = requests.get(f"https://www.virustotal.com/api/v3/{rodzaj}/{wartosc}",
                         headers={"x-apikey": os.getenv("VT_API_KEY", "")}, timeout=TIMEOUT)
        if r.status_code == 429 and proba == 0:   # przekroczony limit – czekamy minutę
            print("    limit VirusTotal – czekam 60 s")
            time.sleep(60)
            continue
        break
    if r.status_code in (400, 404):
        wynik = None                               # VirusTotal nie zna obiektu lub nie przyjmuje takiej nazwy (np. gov.pl)                              # VirusTotal nie zna tego obiektu
    elif r.status_code == 401:
        raise SystemExit("VirusTotal odrzucił klucz API – sprawdź VT_API_KEY w pliku .env")
    else:
        r.raise_for_status()
        wynik = r.json()
    pamiec.zapisz(klucz, wynik)
    return wynik, True


def zapytaj_abuse(ip, pamiec):
    klucz = f"abuse|{ip}"
    if klucz in pamiec.dane:
        return pamiec.get(klucz)
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     headers={"Key": os.getenv("ABUSEIPDB_API_KEY", ""), "Accept": "application/json"},
                     params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=TIMEOUT)
    if r.status_code == 401:
        raise SystemExit("AbuseIPDB odrzucił klucz API – sprawdź ABUSEIPDB_API_KEY w pliku .env")
    r.raise_for_status()
    wynik = r.json()
    pamiec.zapisz(klucz, wynik)
    return wynik


# ============================ Próbka ============================
def probka_z_bazy(n_na_przedzial, ziarno=42):
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(os.getenv("NEO4J_URI"),
                                  auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")))
    wynik = driver.execute_query("""
        MATCH (i:IoC) WHERE i.type IN ['DOMAIN', 'IP'] AND i.reputacja IS NOT NULL
        RETURN i.value AS wartosc, i.type AS typ, i.reputacja AS nasza_reputacja,
               coalesce(i.popularna_domena, false) AS popularna
    """)
    driver.close()
    df = pd.DataFrame([r.data() for r in wynik.records])
    print(f"W bazie: {len(df)} domen i adresów IP z oceną reputacji")

    czesci = []
    for nazwa, od, do in PRZEDZIALY:
        przedzial = df[(df["nasza_reputacja"] >= od) & (df["nasza_reputacja"] < do)]
        # w każdym przedziale po połowie domen i adresów IP (jeśli wystarczy)
        for typ in ["DOMAIN", "IP"]:
            czesc = przedzial[przedzial["typ"] == typ]
            ile = min(len(czesc), n_na_przedzial // 2)
            czesci.append(czesc.sample(ile, random_state=ziarno).assign(grupa=nazwa))
    return pd.concat(czesci, ignore_index=True)


def probka_legalnych():
    from src.risk.ioc_reputation import popularne_domeny
    from src.scan.bazy_publiczne import sprawdz

    popularne = popularne_domeny()
    wiersze = []
    for domena in LEGALNE:
        b = sprawdz(domena, popularne)
        rep = b.get("reputacja")
        wiersze.append({"wartosc": domena, "typ": "DOMAIN", "grupa": "legalne (spoza bazy)",
                        "nasza_reputacja": round(rep["reputacja"], 1) if rep else 0.0,
                        "popularna": bool(b.get("popularna_domena"))})
    return pd.DataFrame(wiersze)


# ============================ Analiza ============================
def analiza(df):
    from scipy.stats import spearmanr
    from sklearn.metrics import roc_auc_score

    df = df.copy()
    df["vt_wykryty"] = df["vt_zlosliwe"] >= 1
    df["vt_zlosliwy_2"] = df["vt_zlosliwe"] >= 2

    grupy = df.groupby("grupa", sort=False).agg(
        n=("wartosc", "count"),
        nasza_srednia=("nasza_reputacja", "mean"),
        vt_wykryte_proc=("vt_wykryty", lambda s: 100 * s.mean()),
        vt_zlosliwe_2_proc=("vt_zlosliwy_2", lambda s: 100 * s.mean()),
        vt_srednio_silnikow=("vt_zlosliwe", "mean"),
        vt_nieznane=("vt_znany", lambda s: int((~s).sum())),
    ).round(1).reset_index()

    ip = df[df["typ"] == "IP"].dropna(subset=["abuse_ocena"])
    abuse = ip.groupby("grupa", sort=False).agg(
        n_ip=("wartosc", "count"), abuse_srednia=("abuse_ocena", "mean"),
        abuse_powyzej_50_proc=("abuse_ocena", lambda s: 100 * (s >= 50).mean()),
    ).round(1).reset_index()
    grupy = grupy.merge(abuse, on="grupa", how="left")

    miary = {}
    rho, p = spearmanr(df["nasza_reputacja"], df["vt_zlosliwe"])
    miary["spearman_vt"] = {"rho": round(rho, 3), "p": round(p, 4), "n": len(df)}
    if len(ip) >= 5:
        rho, p = spearmanr(ip["nasza_reputacja"], ip["abuse_ocena"])
        miary["spearman_abuseipdb"] = {"rho": round(rho, 3), "p": round(p, 4), "n": len(ip)}
    if df["vt_zlosliwy_2"].nunique() == 2:
        miary["roc_auc_vt_2"] = round(roc_auc_score(df["vt_zlosliwy_2"], df["nasza_reputacja"]), 3)

    # zgodność decyzji: my „wysoka” (>= 60) vs VirusTotal „złośliwy” (>= 2 silniki)
    my_grozny = df["nasza_reputacja"] >= 60
    tabela = pd.crosstab(my_grozny.map({True: "my: wysoka", False: "my: niska/średnia"}),
                         df["vt_zlosliwy_2"].map({True: "VT: złośliwy (>=2)", False: "VT: nie"}))
    return df, grupy, miary, tabela


def wykres(df):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    FIG_DIR.mkdir(exist_ok=True)
    kolory = {"niska (< 30)": "#55A868", "średnia (30–59)": "#DD8452",
              "wysoka (>= 60)": "#C44E52", "legalne (spoza bazy)": "#4C72B0"}
    fig, ax = plt.subplots(figsize=(7, 4))
    for grupa, czesc in df.groupby("grupa", sort=False):
        ax.scatter(czesc["nasza_reputacja"], czesc["vt_zlosliwe"], label=grupa,
                   color=kolory.get(grupa, "gray"), alpha=0.8, edgecolor="white")
    ax.set_xlabel("Nasza reputacja zagrożenia (0–100)")
    ax.set_ylabel("Liczba silników VirusTotal: złośliwy")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "porownanie_virustotal.png", dpi=200)
    plt.close(fig)
    print(f"Wykres zapisano: {FIG_DIR / 'porownanie_virustotal.png'}")


# ============================ Uruchomienie ============================
def main(n_na_przedzial):
    for zmienna in ("VT_API_KEY", "ABUSEIPDB_API_KEY"):
        if not os.getenv(zmienna):
            raise SystemExit(f"Brak {zmienna} w pliku .env")

    PROC_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.concat([probka_z_bazy(n_na_przedzial), probka_legalnych()], ignore_index=True)
    print(f"Próbka: {len(df)} obiektów")
    print(df.groupby(["grupa", "typ"], sort=False).size().to_string(), "\n")

    pamiec = Pamiec()
    wiersze = []
    for i, w in enumerate(df.itertuples(), 1):
        print(f"[{i}/{len(df)}] {w.typ} {w.wartosc}")
        vt, nowe_zapytanie = zapytaj_vt(w.wartosc, w.typ, pamiec)
        wiersz = {**w._asdict(), **odczytaj_vt(vt)}
        if w.typ == "IP":
            wiersz.update(odczytaj_abuse(zapytaj_abuse(w.wartosc, pamiec)))
        wiersze.append(wiersz)
        if nowe_zapytanie and i < len(df):
            time.sleep(PRZERWA_VT)

    wyniki = pd.DataFrame(wiersze).drop(columns=["Index"])
    for kolumna in ("abuse_ocena", "abuse_zgloszen"):
        if kolumna not in wyniki:
            wyniki[kolumna] = np.nan
    wyniki, grupy, miary, tabela = analiza(wyniki)
    wyniki.to_csv(PROC_DIR / "porownanie_reputacji.csv", index=False, encoding="utf-8-sig")

    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print("\n=== Porównanie według przedziałów naszej reputacji ===")
        print(grupy.to_string(index=False))
        print("\n=== Zgodność decyzji (my: reputacja >= 60, VirusTotal: >= 2 silniki) ===")
        print(tabela.to_string())
    print("\n=== Miary zgodności ===")
    print(json.dumps(miary, ensure_ascii=False, indent=2))

    rozbiezne = wyniki[((wyniki["nasza_reputacja"] >= 60) & (wyniki["vt_zlosliwe"] == 0)) |
                       ((wyniki["nasza_reputacja"] < 30) & (wyniki["vt_zlosliwe"] >= 2))]
    if len(rozbiezne):
        print("\n=== Największe rozbieżności (do omówienia w sprawozdaniu) ===")
        print(rozbiezne[["wartosc", "typ", "grupa", "nasza_reputacja", "vt_zlosliwe",
                         "abuse_ocena"]].to_string(index=False))

    with open(PROC_DIR / "porownanie_raport.json", "w", encoding="utf-8") as f:
        json.dump({"grupy": grupy.to_dict("records"), "miary": miary,
                   "zgodnosc": tabela.to_dict()}, f, ensure_ascii=False, indent=2, default=str)
    wykres(wyniki)
    print(f"Wyniki zapisano w {PROC_DIR}")


if __name__ == "__main__":
    a = argparse.ArgumentParser(description="Porównanie reputacji z VirusTotal i AbuseIPDB")
    a.add_argument("--n", type=int, default=12, help="liczba wskaźników z każdego przedziału")
    main(a.parse_args().n)