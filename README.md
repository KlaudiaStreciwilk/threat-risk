# Analiza reputacji i estymacja ryzyka zagrożeń cybernetycznych

Prototyp systemu do automatycznego zbierania danych o zagrożeniach (OSINT / Threat Intelligence),
oceny ich reputacji oraz dynamicznej estymacji ryzyka.

System:
- pobiera i ujednolica dane z otwartych źródeł,
- wyciąga z tekstów raportów encje (CVE, IP, domeny, URL, hashe, nazwy malware, grup APT i oprogramowania),
- klasyfikuje opisy jako krytyczne zagrożenie lub szum informacyjny,
- zapisuje zagrożenia i powiązania między nimi w grafowej bazie Neo4j,
- wylicza dynamiczne ryzyko podatności i reputację wskaźników kompromitacji (0–100),
- prezentuje wyniki w interaktywnym panelu (Streamlit),
- ocenia dowolną stronę WWW: pasywna analiza zabezpieczeń z weryfikacją certyfikatu SSL/TLS oraz agent AI (Gemini), który sam wybiera źródła i pisze raport z uzasadnieniem,
- zawiera narzędzia do oceny samego systemu: pomiary czasu, kontrolę wycieku danych w klasyfikatorze oraz porównanie reputacji z VirusTotal i AbuseIPDB.

## Źródła danych

| Źródło | Co dostarcza |
|---|---|
| NVD API 2.0 | podatności (CVE): opis, CVSS, CWE, producenci i produkty |
| EPSS (FIRST.org) | prawdopodobieństwo wykorzystania podatności w ciągu 30 dni |
| CISA KEV | podatności wykorzystywane w atakach (w tym przez ransomware) |
| ThreatFox (abuse.ch) | wskaźniki kompromitacji (IoC) powiązane z malware |
| AlienVault OTX | raporty o zagrożeniach (teksty, IoC, malware, grupy APT) |
| MITRE ATT&CK | nazwy i aliasy grup APT oraz rodzin malware (słownik) |
| Tranco | lista najpopularniejszych domen (odróżnianie stron legalnych) |
| URLhaus (abuse.ch) | adresy rozsyłające malware, czarne listy (sprawdzane na żywo) |
| RDAP | data rejestracji domeny (sprawdzana na żywo przez agenta) |
| VirusTotal, AbuseIPDB | niezależna ocena reputacji (tylko do porównania z naszym algorytmem) |

## Wymagania

- Python 3.13
- Docker (baza Neo4j 5 Community)
- darmowe klucze API: NVD (opcjonalny), abuse.ch, AlienVault OTX, Google Gemini (agent AI),
  VirusTotal i AbuseIPDB (opcjonalne – tylko do porównania reputacji)

## Instalacja

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

Skopiuj `.env.example` jako `.env` i uzupełnij klucze:
```
NVD_API_KEY=
ABUSECH_AUTH_KEY=
OTX_API_KEY=
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=
GEMINI_API_KEY=
VT_API_KEY=
ABUSEIPDB_API_KEY=
```
Klucz Gemini można utworzyć bezpłatnie na stronie https://aistudio.google.com/apikey.
Opcjonalnie zmienną `GEMINI_MODEL` można wskazać model, od którego agent ma zaczynać
(domyślnie najnowszy z listy w `src/agent/agent.py`).

Uruchom bazę Neo4j (hasło takie jak w `.env`):
```powershell
docker run -d --name neo4j -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/<haslo> -v neo4j_data:/data neo4j:5-community
```
Przy kolejnych uruchomieniach wystarczy `docker start neo4j`.

## Uruchomienie całego przetwarzania

Kroki trzeba wykonać w tej kolejności (każdy korzysta z wyników poprzednich):

```powershell
# 1. Pobieranie danych
python src\ingest\nvd.py
python src\ingest\enrich.py
python src\ingest\threatfox.py
python src\ingest\otx.py

# 2. Baza grafowa
python src\db\load_graph.py

# 3. Ekstrakcja encji
python -m src.extract.build_dictionary
python -m src.extract.run_ner
python -m src.extract.evaluate
python -m src.db.load_reports

# 4. Klasyfikator
python -m src.model.prepare_data
python -m src.model.baseline
python -m src.model.transformer      # opcjonalnie: ok. 1,5 h na procesorze
python -m src.model.apply            # wymaga wcześniejszego uruchomienia transformer.py

# 5. Ocena ryzyka i reputacji
python -m src.risk.cve_risk
python -m src.risk.ioc_reputation
python -m src.risk.evaluate_risk
python -m src.db.load_risk
```

Analiza strony i agent AI nie wymagają tego przetwarzania – sprawdzają strony na żywo.

## Panel

```powershell
streamlit run app/Start.py
```
Panel otwiera się pod adresem http://localhost:8501 i zawiera sześć stron:
- **Start** – podsumowanie danych i najgroźniejsze zagrożenia,
- **Wyszukiwarka** – reputacja IP, domeny, URL, hasha lub CVE wraz z wyjaśnieniem wyniku,
- **Ranking** – podatności według ryzyka z filtrami i eksportem do CSV,
- **Graf** – interaktywny graf powiązań wokół wybranego obiektu,
- **Analiza strony** – ocena zabezpieczeń dowolnej strony (nagłówki, ciasteczka, formularze, technologie, certyfikat SSL/TLS) i jej reputacji w publicznych bazach zagrożeń,
- **Agent** – agent AI sprawdza stronę w kilku źródłach i przygotowuje raport z werdyktem.

## Agent AI

Agent (`src/agent/`) korzysta z modelu Gemini. Model sam decyduje, których narzędzi użyć
(DNS, wiek domeny, certyfikat HTTPS, bazy zagrożeń, pasywna analiza strony), waży wyniki
i pisze raport z werdyktem (bezpieczna / podejrzana / złośliwa) oraz uzasadnieniem.
Gdy model jest przeciążony lub niedostępny, agent automatycznie przechodzi do zapasowego.

Można go też uruchomić z terminala:
```powershell
python -m src.agent.agent        # agent dla dwóch stron testowych
python -m src.agent.tools        # same narzędzia, bez modelu AI
python -m src.agent.lista_modeli # dostępne modele Gemini dla Twojego klucza
```

Uwaga: w darmowym planie Gemini przesłane dane mogą być wykorzystywane przez Google,
dlatego nie należy sprawdzać agentem adresów zawierających poufne informacje.

## Ocena systemu

```powershell
python -m src.pomiary.czas strony          # czas analizy 20 stron (min., maks., średnia, mediana)
python -m src.pomiary.czas baza            # czas zapytań do Neo4j
python -m src.pomiary.czas agent           # czas pracy agenta AI
python -m src.pomiary.czas etl             # czas całego potoku (pobiera NOWE dane!)
python -m src.model.kontrola_wycieku       # kontrola wycieku danych w klasyfikatorze
python -m src.risk.porownanie_reputacji    # porównanie reputacji z VirusTotal i AbuseIPDB (ok. 15 min)
python -m src.scan.certyfikat              # weryfikacja certyfikatów na stronach testowych badssl.com
```
Wyniki pomiarów trafiają do `wyniki_pomiarow/`, a wykresy do `figures/`.

## Testy

```powershell
pytest tests -v
```
99 testów jednostkowych. Testy agenta, certyfikatów i porównania reputacji działają bez
internetu i bez kluczy API (korzystają z udawanego modelu, certyfikatów generowanych
w teście i lokalnego serwera HTTPS).

## Struktura projektu

```
threat-risk/
├── app/                  panel Streamlit
│   ├── Start.py          strona startowa
│   ├── baza.py           wspólne połączenie z Neo4j
│   └── pages/            wyszukiwarka, ranking, graf, analiza strony, agent
├── src/
│   ├── ingest/           pobieranie danych (NVD, EPSS/KEV, ThreatFox, OTX)
│   ├── extract/          ekstrakcja encji (regex, słownik, spaCy) i jej ocena
│   ├── model/            klasyfikator: TF-IDF, DistilBERT, porównanie, kontrola wycieku
│   ├── risk/             ryzyko CVE, reputacja IoC, ocena algorytmu, porównanie z VirusTotal
│   ├── db/               ładowanie danych i wyników do Neo4j
│   ├── scan/             pasywna analiza stron, certyfikaty SSL/TLS, bazy zagrożeń
│   ├── agent/            agent AI: narzędzia i pętla z modelem Gemini
│   └── pomiary/          pomiary czasu działania systemu
├── tests/                testy jednostkowe (pytest)
├── figures/              wykresy do sprawozdania
├── data/                 dane (nie są przechowywane w repozytorium)
└── models/               wytrenowane modele (nie są przechowywane w repozytorium)
```

This product uses the NVD API but is not endorsed or certified by the NVD.