"""Pomiary czasu działania systemu: potok ETL, analiza stron i zapytania do bazy Neo4j.

Uruchamianie (z głównego folderu projektu):
    python -m src.pomiary.czas strony            # analiza stron, ok. 10 min
    python -m src.pomiary.czas strony --agent    # dodatkowo pełny agent AI (dłużej, zużywa limit Gemini)
    python -m src.pomiary.czas agent             # tylko agent AI (domyślnie 5 stron)
    python -m src.pomiary.czas baza              # zapytania do Neo4j, ok. 1 min (baza musi działać)
    python -m src.pomiary.czas etl               # cały potok ETL – długo, pobiera NOWE dane!

Wyniki trafiają do folderu wyniki_pomiarow/ (surowe pomiary i statystyki w CSV),
a podsumowanie wypisywane jest w terminalu.
"""
import argparse
import os
import platform
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd

KATALOG_PROJEKTU = Path(__file__).resolve().parents[2]
KATALOG_WYNIKOW = KATALOG_PROJEKTU / "wyniki_pomiarow"

# 20 stron różnego typu: popularne serwisy, polskie strony, uczelnie, banki
# oraz strony testowe badssl.com z celowo błędnymi certyfikatami
STRONY = [
    "google.com", "wikipedia.org", "github.com", "microsoft.com", "amazon.com",
    "onet.pl", "wp.pl", "allegro.pl", "gov.pl", "olx.pl",
    "prz.edu.pl", "uw.edu.pl", "mbank.pl", "pkobp.pl", "interia.pl",
    "example.com", "neverssl.com",
    "expired.badssl.com", "self-signed.badssl.com", "wrong.host.badssl.com",
]

# Kroki potoku ETL – w tej samej kolejności co w README
KROKI_ETL = [
    ("1. Pobieranie danych", "NVD", ["src/ingest/nvd.py"]),
    ("1. Pobieranie danych", "EPSS i CISA KEV", ["src/ingest/enrich.py"]),
    ("1. Pobieranie danych", "ThreatFox", ["src/ingest/threatfox.py"]),
    ("1. Pobieranie danych", "AlienVault OTX", ["src/ingest/otx.py"]),
    ("2. Baza grafowa", "Ładowanie grafu", ["src/db/load_graph.py"]),
    ("3. Ekstrakcja encji", "Budowa słownika", ["-m", "src.extract.build_dictionary"]),
    ("3. Ekstrakcja encji", "Ekstrakcja (NER)", ["-m", "src.extract.run_ner"]),
    ("3. Ekstrakcja encji", "Ocena ekstrakcji", ["-m", "src.extract.evaluate"]),
    ("3. Ekstrakcja encji", "Ładowanie raportów", ["-m", "src.db.load_reports"]),
    ("4. Klasyfikator", "Przygotowanie danych", ["-m", "src.model.prepare_data"]),
    ("4. Klasyfikator", "Model TF-IDF", ["-m", "src.model.baseline"]),
    ("4. Klasyfikator", "DistilBERT (trening)", ["-m", "src.model.transformer"]),
    ("4. Klasyfikator", "Zastosowanie modelu", ["-m", "src.model.apply"]),
    ("5. Ryzyko i reputacja", "Ryzyko CVE", ["-m", "src.risk.cve_risk"]),
    ("5. Ryzyko i reputacja", "Reputacja IoC", ["-m", "src.risk.ioc_reputation"]),
    ("5. Ryzyko i reputacja", "Ocena algorytmu", ["-m", "src.risk.evaluate_risk"]),
    ("5. Ryzyko i reputacja", "Zapis wyników do bazy", ["-m", "src.db.load_risk"]),
]
KROKI_DLUGIE = {"DistilBERT (trening)", "Zastosowanie modelu"}  # ok. 1,5 h na procesorze


# ============================ Funkcje pomocnicze ============================
def zmierz(funkcja, *args, **kwargs):
    """Uruchamia funkcję i zwraca (wynik, czas w sekundach, opis błędu lub None)."""
    t0 = time.perf_counter()
    try:
        wynik, blad = funkcja(*args, **kwargs), None
    except Exception as e:  # pomiar ma się nie przerywać przez jedną stronę
        wynik, blad = None, f"{type(e).__name__}: {e}"
    return wynik, time.perf_counter() - t0, blad


def statystyki(df, grupa, kolumna="czas_s"):
    """Liczba pomiarów, min, max, średnia, mediana i odchylenie standardowe dla każdej grupy."""
    s = (df.groupby(grupa, sort=False)[kolumna]
         .agg(n="count", min="min", max="max", srednia="mean", mediana="median", odch_std="std")
         .round(3).reset_index())
    return s


def zapisz(df, nazwa):
    KATALOG_WYNIKOW.mkdir(exist_ok=True)
    sciezka = KATALOG_WYNIKOW / nazwa
    df.to_csv(sciezka, index=False, encoding="utf-8-sig")  # utf-8-sig: polskie znaki w Excelu
    return sciezka


def wypisz(tytul, df):
    print(f"\n=== {tytul} ===")
    with pd.option_context("display.max_rows", 200, "display.width", 200):
        print(df.to_string(index=False))


def info_o_komputerze():
    print(f"Pomiar: {datetime.now():%Y-%m-%d %H:%M}")
    print(f"System: {platform.platform()}")
    print(f"Procesor: {platform.processor() or 'nieznany'}, rdzenie logiczne: {os.cpu_count()}")
    print(f"Python: {platform.python_version()}")


# ============================ 1. Potok ETL ============================
def pomiar_etl(z_transformerem=False):
    print("UWAGA: ten pomiar uruchamia cały potok, więc pobiera NOWE dane i nadpisuje "
          "pliki w data/ oraz uzupełnia bazę Neo4j.")
    if input("Kontynuować? (t/n): ").strip().lower() != "t":
        return

    wiersze = []
    for etap, nazwa, polecenie in KROKI_ETL:
        if nazwa in KROKI_DLUGIE and not z_transformerem:
            print(f"\n--- pomijam: {nazwa} (dodaj --z-transformerem, żeby zmierzyć; ok. 1,5 h)")
            continue
        print(f"\n--- {etap} | {nazwa}: python {' '.join(polecenie)}")
        t0 = time.perf_counter()
        proces = subprocess.run([sys.executable, *polecenie], cwd=KATALOG_PROJEKTU)
        czas = time.perf_counter() - t0
        wiersze.append({"etap": etap, "krok": nazwa, "czas_s": round(czas, 1),
                        "czas_min": round(czas / 60, 2),
                        "status": "OK" if proces.returncode == 0 else f"błąd ({proces.returncode})"})
        zapisz(pd.DataFrame(wiersze), "etl_kroki.csv")  # zapis po każdym kroku – nic nie przepadnie

    df = pd.DataFrame(wiersze)
    etapy = df.groupby("etap", sort=False)["czas_s"].sum().reset_index()
    etapy["czas_min"] = (etapy["czas_s"] / 60).round(2)
    etapy["udzial_proc"] = (100 * etapy["czas_s"] / etapy["czas_s"].sum()).round(1)
    zapisz(etapy, "etl_etapy.csv")

    wypisz("ETL – kroki", df)
    wypisz("ETL – etapy", etapy)
    print(f"\nŁĄCZNIE: {df['czas_s'].sum():.1f} s = {df['czas_s'].sum() / 60:.1f} min")


# ============================ 2. Analiza stron ============================
def pomiar_stron(powtorzenia=3, z_agentem=False, stron_agenta=5):
    from src.agent.tools import sprawdz_dns, sprawdz_wiek_domeny
    from src.risk.ioc_reputation import popularne_domeny
    from src.scan.bazy_publiczne import sprawdz
    from src.scan.certyfikat import sprawdz_certyfikat
    from src.scan.pasywna import analizuj

    _, czas_tranco, _ = zmierz(popularne_domeny)
    popularne = popularne_domeny()
    print(f"Jednorazowe wczytanie listy Tranco: {czas_tranco:.2f} s")

    skladniki = [
        ("Pobranie strony i reguły (bez certyfikatu)", lambda a: analizuj(a, sprawdzaj_certyfikat=False)),
        ("Weryfikacja certyfikatu SSL/TLS", sprawdz_certyfikat),
        ("Bazy zagrożeń (ThreatFox, URLhaus, OTX)", lambda a: sprawdz(a, popularne)),
        ("DNS", sprawdz_dns),
        ("Wiek domeny (RDAP)", sprawdz_wiek_domeny),
        ("Strona „Analiza strony” – łącznie", lambda a: (analizuj(a), sprawdz(a, popularne))),
    ]

    wiersze = []
    for i, strona in enumerate(STRONY, 1):
        print(f"[{i}/{len(STRONY)}] {strona}")
        for nr in range(1, powtorzenia + 1):
            for nazwa, funkcja in skladniki:
                wynik, czas, blad = zmierz(funkcja, strona)
                # błąd strony (np. brak odpowiedzi) zwracany jest w wyniku, a nie jako wyjątek
                if blad is None and getattr(wynik, "blad", None):
                    blad = wynik.blad
                if blad is None and isinstance(wynik, dict) and wynik.get("blad"):
                    blad = wynik["blad"]
                wiersze.append({"strona": strona, "powtorzenie": nr, "skladnik": nazwa,
                                "czas_s": round(czas, 3), "blad": (blad or "")[:120]})
        zapisz(pd.DataFrame(wiersze), "strony_pomiary.csv")

    df = pd.DataFrame(wiersze)
    staty = statystyki(df, "skladnik")
    zapisz(staty, "strony_statystyki.csv")
    wypisz("Analiza stron – statystyki dla każdego składnika (wszystkie strony i powtórzenia)", staty)

    lacznie = df[df["skladnik"] == "Strona „Analiza strony” – łącznie"]
    na_strone = lacznie.groupby("strona", sort=False)["czas_s"].agg(["min", "mean", "max"]).round(2)
    na_strone = na_strone.sort_values("mean").reset_index()
    zapisz(na_strone, "strony_na_strone.csv")
    wypisz("„Analiza strony” – czas dla poszczególnych stron (od najszybszej)", na_strone)

    bledy = df[df["blad"] != ""].groupby(["strona", "skladnik"]).size()
    if len(bledy):
        print("\nPomiary zakończone błędem (np. strona nie odpowiada):")
        print(bledy.to_string())

    if z_agentem:
        pomiar_agenta(STRONY[:stron_agenta])


def pomiar_agenta(strony):
    from src.agent.agent import zbadaj_strone

    wiersze = []
    for i, strona in enumerate(strony, 1):
        print(f"[agent {i}/{len(strony)}] {strona}")
        wynik, czas, blad = zmierz(zbadaj_strone, strona)
        czas_narzedzi = sum(k["czas_s"] for k in wynik["kroki"]) if wynik else None
        wiersze.append({
            "strona": strona, "czas_s": round(czas, 1),
            "czas_narzedzi_s": round(czas_narzedzi, 1) if czas_narzedzi is not None else None,
            "czas_modelu_s": round(czas - czas_narzedzi, 1) if czas_narzedzi is not None else None,
            "liczba_narzedzi": len(wynik["kroki"]) if wynik else None,
            "model": wynik["model"] if wynik else None,
            "blad": (blad or "")[:120],
        })
        zapisz(pd.DataFrame(wiersze), "agent_pomiary.csv")

    df = pd.DataFrame(wiersze)
    wypisz("Agent AI – czas dla poszczególnych stron", df)
    ok = df[df["blad"] == ""]
    if len(ok):
        staty = ok[["czas_s", "czas_narzedzi_s", "czas_modelu_s"]].agg(
            ["min", "max", "mean", "median"]).round(1).T.reset_index(names="czas")
        zapisz(staty, "agent_statystyki.csv")
        wypisz("Agent AI – statystyki", staty)


# ============================ 3. Zapytania do bazy ============================
LINK = """CASE r.source
    WHEN 'OTX' THEN 'https://otx.alienvault.com/pulse/' + substring(r.id, 4)
    WHEN 'ThreatFox' THEN 'https://threatfox.abuse.ch/ioc/' + substring(r.id, 3) + '/'
END"""

ZAPYTANIA = [
    ("Wyszukiwarka – wskaźnik IoC", "ioc", """
        MATCH (i:IoC) WHERE i.value IN $warianty
        OPTIONAL MATCH (i)-[:ASSOCIATED_WITH]->(m:Malware)
        RETURN i {.*} AS ioc, collect(DISTINCT m.name) AS malware LIMIT 1"""),
    ("Wyszukiwarka – raporty dla IoC", "ioc", f"""
        MATCH (r:Report)-[:MENTIONS]->(i:IoC) WHERE i.value IN $warianty
        OPTIONAL MATCH (r)-[:ATTRIBUTED_TO]->(a:Actor)
        RETURN r.source, left(r.published, 10), coalesce(r.title, r.threat_type),
               collect(DISTINCT a.name), {LINK}"""),
    ("Wyszukiwarka – podatność CVE", "cve", """
        MATCH (c:CVE {id: $id})
        OPTIONAL MATCH (c)-[:AFFECTS_VENDOR]->(v:Vendor)
        OPTIONAL MATCH (c)-[:AFFECTS]->(p:Product)
        OPTIONAL MATCH (c)-[:HAS_WEAKNESS]->(w:CWE)
        RETURN c {.*} AS cve, collect(DISTINCT v.name), collect(DISTINCT p.name), collect(DISTINCT w.id)"""),
    ("Wyszukiwarka – podobne wyniki (CONTAINS)", "fragment", """
        CALL {
            MATCH (i:IoC) WHERE toLower(i.value) CONTAINS toLower($q)
            RETURN i.value AS wartosc, i.reputacja AS wynik
            UNION
            MATCH (c:CVE) WHERE c.id CONTAINS toUpper($q)
            RETURN c.id AS wartosc, c.ryzyko AS wynik
        }
        RETURN wartosc, wynik ORDER BY wynik DESC LIMIT 20"""),
    ("Ranking – wszystkie ocenione podatności", None, """
        MATCH (c:CVE) WHERE c.ryzyko IS NOT NULL
        RETURN c.id, c.ryzyko, c.poziom, c.cvss_score, c.epss, c.in_kev, c.published,
               left(c.description, 200)"""),
    ("Graf – powiązania 2. stopnia (maks. 80 ścieżek)", "cve", """
        MATCH p = (c:CVE {id: $id})-[*1..2]-(x)
        RETURN p LIMIT 80"""),
    ("Start – liczba obiektów każdego typu", None, """
        MATCH (n) RETURN labels(n)[0] AS typ, count(*) AS liczba"""),
]


def pomiar_bazy(powtorzenia=20):
    from dotenv import load_dotenv
    from neo4j import GraphDatabase

    load_dotenv(KATALOG_PROJEKTU / ".env")
    driver = GraphDatabase.driver(os.getenv("NEO4J_URI"),
                                  auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD")))
    driver.verify_connectivity()

    def zapytaj(cypher, **parametry):
        wynik = driver.execute_query(cypher, parameters_=parametry)
        return len(wynik.records)

    # losowe próbki z bazy, żeby nie mierzyć w kółko tego samego (pamięć podręczna bazy)
    ioc = [r["v"] for r in driver.execute_query(
        "MATCH (i:IoC) WITH i, rand() AS los ORDER BY los LIMIT $n RETURN i.value AS v",
        parameters_={"n": powtorzenia}).records]
    cve = [r["v"] for r in driver.execute_query(
        "MATCH (c:CVE) WHERE c.ryzyko IS NOT NULL WITH c, rand() AS los ORDER BY los LIMIT $n "
        "RETURN c.id AS v", parameters_={"n": powtorzenia}).records]

    def parametry(rodzaj, nr):
        if rodzaj == "ioc":
            v = ioc[nr % len(ioc)]
            return {"warianty": sorted({v, v.lower()})}
        if rodzaj == "cve":
            return {"id": cve[nr % len(cve)]}
        if rodzaj == "fragment":
            return {"q": ioc[nr % len(ioc)][:6]}
        return {}

    wiersze = []
    for nazwa, rodzaj, cypher in ZAPYTANIA:
        print(f"- {nazwa}")
        for nr in range(powtorzenia + 1):  # pomiar nr 0 to pierwsze („zimne”) wywołanie
            wiersze_wyniku, czas, blad = zmierz(zapytaj, cypher, **parametry(rodzaj, nr))
            wiersze.append({"zapytanie": nazwa, "pierwsze": nr == 0, "czas_ms": round(czas * 1000, 1),
                            "liczba_wierszy": wiersze_wyniku, "blad": (blad or "")[:120]})
    driver.close()

    df = pd.DataFrame(wiersze)
    zapisz(df, "baza_pomiary.csv")
    zimne = df[df["pierwsze"]].set_index("zapytanie")["czas_ms"].rename("pierwsze_ms")
    staty = statystyki(df[~df["pierwsze"]], "zapytanie", "czas_ms").set_index("zapytanie")
    staty = staty.join(zimne)
    staty["srednio_wierszy"] = df[~df["pierwsze"]].groupby("zapytanie")["liczba_wierszy"].mean().round(0)
    staty = staty.reset_index()
    zapisz(staty, "baza_statystyki.csv")
    wypisz("Zapytania do bazy – czasy w milisekundach (bez pierwszego wywołania)", staty)


# ============================ Uruchomienie ============================
if __name__ == "__main__":
    argumenty = argparse.ArgumentParser(description="Pomiary czasu działania systemu")
    argumenty.add_argument("co", choices=["etl", "strony", "baza", "agent"])
    argumenty.add_argument("--powtorzenia", type=int, default=None,
                           help="liczba powtórzeń (domyślnie: strony 3, baza 20)")
    argumenty.add_argument("--agent", action="store_true", help="zmierz też pełnego agenta AI")
    argumenty.add_argument("--stron-agenta", type=int, default=5)
    argumenty.add_argument("--z-transformerem", action="store_true",
                           help="w ETL zmierz też trening DistilBERT (ok. 1,5 h)")
    a = argumenty.parse_args()

    info_o_komputerze()
    if a.co == "etl":
        pomiar_etl(a.z_transformerem)
    elif a.co == "strony":
        pomiar_stron(a.powtorzenia or 3, a.agent, a.stron_agenta)
    elif a.co == "agent":
        pomiar_agenta(STRONY[:a.stron_agenta])
    else:
        pomiar_bazy(a.powtorzenia or 20)
    print(f"\nWyniki zapisano w folderze: {KATALOG_WYNIKOW}")
