"""Pasywna analiza struktury stron WWW i porównanie ich zabezpieczeń."""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # katalog projektu, żeby działał import src
from src.scan.pasywna import analizuj  # noqa: E402
from src.scan.bazy_publiczne import sprawdz  # noqa: E402
from src.risk.ioc_reputation import popularne_domeny  # noqa: E402

from baza import zapytanie, polaczenie, etykieta_poziomu  # noqa: E402

st.set_page_config(page_title="Analiza strony", page_icon="🧭", layout="wide")

IKONY_WAG = {"wysokie": "🔴", "średnie": "🟠", "niskie": "🟡"}


def czy_baza_dziala():
    try:
        polaczenie().verify_connectivity()
        return True
    except Exception:
        return False


@st.cache_data(ttl=300, show_spinner=False)
def analiza(adres):
    return analizuj(adres)


@st.cache_resource(show_spinner="Wczytuję listę popularnych domen (Tranco)...")
def popularne():
    return popularne_domeny()


@st.cache_data(ttl=600, show_spinner=False)
def bazy(adres):
    return sprawdz(adres, popularne())


def pokaz_bazy(b):
    """Sekcja: czy domena występuje w publicznych bazach zagrożeń i jaka jest jej reputacja."""
    st.markdown("#### Publiczne bazy zagrożeń")
    st.caption(f"Sprawdzana domena: `{b['host']}`. Zapytania idą tylko do ThreatFox, URLhaus i OTX, nie do strony.")
    for baza, blad in b["bledy"].items():
        st.warning(f"{baza}: nie udało się sprawdzić ({blad})")

    rep = b["reputacja"]
    uh = b["urlhaus"] or {}
    k = st.columns(4)
    k[0].metric("Reputacja zagrożenia", f"{rep['reputacja']:.1f} / 100" if rep else "0 / 100")
    k[1].metric("Poziom", etykieta_poziomu(rep["poziom"]) if rep else "brak zgłoszeń")
    k[2].metric("Zgłoszenia (ThreatFox + OTX)", len(b["zgloszenia"]))
    k[3].metric("Adresy z malware (URLhaus)", uh.get("adresy", 0))

    if not b["zgloszenia"] and not uh.get("znaleziono"):
        st.success("Domeny nie ma w żadnej z baz. To nie gwarancja bezpieczeństwa – tylko brak zgłoszeń.")
    if b["popularna_domena"]:
        st.info("Domena jest w 100 000 najpopularniejszych stron świata (Tranco) – wynik obniżony (×0,2), "
                "bo zwykle pojawia się w raportach jako podszywana marka, a nie jako źródło ataku.")
    if b["otx_zaufanie"]:
        st.info("OTX oznacza tę domenę jako zaufaną: " + ", ".join(sorted(set(filter(None, b["otx_zaufanie"])))))
    if uh.get("czarne_listy"):
        st.error("Domena jest na czarnych listach: " + ", ".join(uh["czarne_listy"]))
    if uh.get("aktywne"):
        st.error(f"URLhaus: {uh['aktywne']} adresów z tej domeny nadal rozsyła malware.")
    if uh.get("link"):
        st.markdown(f"[Wpis w URLhaus]({uh['link']})")

    if rep:
        st.markdown("##### Dlaczego taki wynik?")
        st.dataframe(pd.DataFrame([
            ("Pewność zgłoszenia", rep["s_pewnosc"], "najwyższa pewność z ThreatFox (dla OTX przyjęto 0,7)"),
            ("Powiązania", rep["s_powiazania"], "1 = grupa APT, 0,7 = znane malware, 0 = brak"),
            ("Częstotliwość zgłoszeń", rep["s_czestosc"], "rośnie z liczbą raportów, maksimum przy 10"),
            ("Potwierdzenie przez 2 źródła", rep["s_zrodla"], "zgłoszona niezależnie w ThreatFox i OTX"),
            ("Świeżość", rep["swiezosc"], f"ostatnie zgłoszenie {int(rep['dni_od_zgloszenia'])} dni temu"),
            ("Kara za popularną domenę", 0.2 if rep["popularna_domena"] else 1.0, "mnożnik: 0,2 lub 1"),
        ], columns=["Składnik", "Wartość", "Co oznacza"]), hide_index=True, width="stretch",
            column_config={"Wartość": st.column_config.ProgressColumn(min_value=0, max_value=1, format="%.2f")})

        st.dataframe(pd.DataFrame(b["zgloszenia"])[["zrodlo", "data", "opis", "malware_nazwa", "link"]]
                     .rename(columns={"zrodlo": "Źródło", "data": "Data", "opis": "Opis",
                                      "malware_nazwa": "Malware", "link": "Link"}),
                     hide_index=True, width="stretch",
                     column_config={"Link": st.column_config.LinkColumn(display_text="otwórz")})


def certyfikat_krotko(w):
    """Jedna komórka tabeli porównawczej, np. '✅ 68 dni, TLS 1.3'."""
    c = w.certyfikat
    if w.blad:
        return "–"
    if c is None:
        return "brak (strona bez HTTPS)"
    if c.blad:
        return "nie sprawdzono"
    if any(p.waga == "wysokie" for p in c.problemy):
        ikona = "❌"
    elif c.problemy:
        ikona = "⚠️"
    else:
        ikona = "✅"
    waznosc = f"{c.dni_do_wygasniecia} dni" if c.dni_do_wygasniecia >= 0 else "wygasł"
    return f"{ikona} {waznosc}, {(c.tls or '?').replace('TLSv', 'TLS ')}"


def pokaz_certyfikat(c):
    """Sekcja: szczegóły certyfikatu SSL/TLS strony."""
    st.markdown("#### Certyfikat SSL/TLS")
    if c is None:
        st.caption("Strona nie używa HTTPS, więc nie ma certyfikatu do sprawdzenia.")
        return
    if c.blad:
        st.warning(f"Nie udało się sprawdzić certyfikatu: {c.blad}")
        return

    k = st.columns(4)
    k[0].metric("Zaufany przez przeglądarki",
                {True: "TAK", False: "NIE"}.get(c.zaufany, "nie sprawdzono"),
                help=None if c.zaufany is not None else
                "Serwer nie odpowiedział na połączenie sprawdzające zaufanie (przekroczony czas).")
    k[1].metric("Ważny jeszcze", f"{c.dni_do_wygasniecia} dni" if c.dni_do_wygasniecia >= 0 else "wygasł",
                help=f"od {c.wazny_od} do {c.wazny_do}")
    k[2].metric("Protokół", (c.tls or "–").replace("TLSv", "TLS "))
    k[3].metric("Pasuje do domeny", "TAK" if c.pasuje_do_domeny else "NIE")

    if c.zaufany is False and c.powod_odrzucenia:
        st.error(f"Przeglądarka odrzuci ten certyfikat: {c.powod_odrzucenia}")

    nazwy = ", ".join(c.nazwy[:10]) + (f" (i {len(c.nazwy) - 10} innych)" if len(c.nazwy) > 10 else "")
    st.dataframe(pd.DataFrame([
        ("Wystawca", c.wystawca),
        ("Wystawiony dla", c.podmiot),
        ("Domeny w certyfikacie", nazwy or "–"),
        ("Ważny od – do", f"{c.wazny_od} – {c.wazny_do} ({c.okres_waznosci_dni} dni)"),
        ("Klucz", c.klucz),
        ("Algorytm podpisu", c.algorytm_podpisu),
        ("Szyfr", c.szyfr or "–"),
        ("Samopodpisany", "tak" if c.samopodpisany else "nie"),
    ], columns=["Cecha", "Wartość"]), hide_index=True, width="stretch")
    st.caption("Problemy z certyfikatem są ujęte w liście problemów poniżej i obniżają ocenę konfiguracji.")


def cve_dla_produktow(produkty):
    """Tylko odczyt z Neo4j: podatności z bazy dotyczące wykrytych produktów."""
    return zapytanie("""
        MATCH (c:CVE)-[:AFFECTS]->(p:Product) WHERE p.name IN $produkty
        RETURN p.name AS produkt, c.id AS CVE, c.ryzyko AS Ryzyko, c.poziom AS Poziom,
               c.cvss_score AS CVSS, c.in_kev AS KEV, left(c.description, 160) AS Opis
        ORDER BY Ryzyko DESC
    """, produkty=produkty)


def ocena_slownie(ocena):
    if ocena is None:
        return "–"
    if ocena >= 85:
        return f"🟢 {ocena}"
    if ocena >= 65:
        return f"🟡 {ocena}"
    if ocena >= 40:
        return f"🟠 {ocena}"
    return f"🔴 {ocena}"


# ============================ Nagłówek ============================
st.title("🧭 Pasywna analiza strony")
st.write(
    "Sprawdza to, co widać w narzędziu **Zbadaj** przeglądarki: nagłówki bezpieczeństwa, ciasteczka, "
    "formularze, ładowane skrypty, wersje użytych technologii oraz **certyfikat SSL/TLS**. "
    "Wpisz jeden lub kilka adresów, każdy w osobnej linii, żeby je porównać."
)
st.info(
    "Analiza jest **pasywna**: wykonuje jedno zwykłe wejście na stronę (żądanie GET) i odczytuje certyfikat "
    "HTTPS, tak jak przeglądarka. Nie wysyła ataków, nie zgaduje ukrytych adresów i nie przegląda podstron. "
    "Wynik pokazuje słabe punkty konfiguracji, a nie potwierdzone włamanie.",
    icon="ℹ️",
)

tekst = st.text_area("Adresy stron", placeholder="przyklad.pl\nhttps://inna-strona.com", height=110)
start = st.button("Analizuj", type="primary")

if start:
    adresy = list(dict.fromkeys(a.strip() for a in tekst.splitlines() if a.strip()))[:10]
    if not adresy:
        st.warning("Wpisz co najmniej jeden adres.")
        st.stop()
    with st.spinner("Pobieram strony, sprawdzam certyfikaty i publiczne bazy..."):
        st.session_state["wyniki"] = [analiza(a) for a in adresy]
        st.session_state["bazy"] = [bazy(a) for a in adresy]

wyniki = st.session_state.get("wyniki")
if not wyniki:
    st.stop()
wyniki_baz = st.session_state["bazy"]

# ============================ Porównanie ============================
st.subheader("Porównanie")
wiersze = []
for w, b in zip(wyniki, wyniki_baz):
    zlicz = {k: sum(p.waga == k for p in w.problemy) for k in IKONY_WAG}
    rep = b["reputacja"]
    wiersze.append({
        "Strona": w.adres_koncowy or w.adres,
        "Ocena konfiguracji (0–100)": ocena_slownie(w.ocena),
        "Reputacja zagrożenia (0–100)": f"{etykieta_poziomu(rep['poziom'])} {rep['reputacja']:.0f}" if rep else "brak zgłoszeń",
        "Czarne listy": ", ".join(b["urlhaus"]["czarne_listy"]) if b["urlhaus"] and b["urlhaus"]["czarne_listy"] else "–",
        "HTTPS": "–" if w.blad else ("✅" if w.adres_koncowy.startswith("https://") else "❌"),
        "Certyfikat": certyfikat_krotko(w),
        "🔴 wysokie": zlicz["wysokie"],
        "🟠 średnie": zlicz["średnie"],
        "🟡 niskie": zlicz["niskie"],
        "Technologie": ", ".join(f"{t.nazwa} {t.wersja or ''}".strip() for t in w.technologie),
        "Uwagi": w.blad or "",
    })
st.dataframe(pd.DataFrame(wiersze), hide_index=True, width="stretch")
st.caption("**Ocena konfiguracji** – jak dobrze strona jest zabezpieczona (100 minus punkty za problemy: "
           "wysokie 15, średnie 8, niskie 3); im wyżej, tym lepiej. **Reputacja zagrożenia** – jak bardzo "
           "domena jest podejrzana według publicznych baz; im wyżej, tym gorzej. **Certyfikat** – ✅ bez "
           "problemów, ⚠️ drobne uwagi, ❌ poważny problem; liczba dni do wygaśnięcia i wersja protokołu TLS.")

# ============================ Szczegóły ============================
baza_ok = czy_baza_dziala()
if not popularne():
    st.warning("Nie wczytano listy popularnych domen (Tranco) – znane, legalne strony mogą dostać zawyżoną reputację.")
zakladki = st.tabs([(w.adres_koncowy or w.adres)[:40] for w in wyniki])
for zakladka, w, b in zip(zakladki, wyniki, wyniki_baz):
    with zakladka:
        pokaz_bazy(b)
        st.divider()
        st.markdown("### Struktura strony")
        if w.blad:
            st.error(f"Nie udało się pobrać strony: {w.blad}")
            continue

        k1, k2, k3 = st.columns(3)
        k1.metric("Ocena konfiguracji", w.ocena)
        k2.metric("Kod odpowiedzi", w.status)
        k3.metric("Znalezione problemy", len(w.problemy))

        pokaz_certyfikat(w.certyfikat)

        st.markdown("#### Problemy")
        if w.problemy:
            kolejnosc = list(IKONY_WAG)
            problemy = sorted(w.problemy, key=lambda p: kolejnosc.index(p.waga))
            st.dataframe(pd.DataFrame([{
                "Waga": f"{IKONY_WAG[p.waga]} {p.waga}", "Kategoria": p.kategoria,
                "Problem": p.opis, "Zalecenie": p.zalecenie,
            } for p in problemy]), hide_index=True, width="stretch")
        else:
            st.success("Nie znaleziono problemów w sprawdzanych obszarach.")

        if w.zaliczone:
            st.markdown("#### Co jest w porządku")
            st.markdown("\n".join(f"- ✅ {z}" for z in w.zaliczone))

        st.markdown("#### Wykryte technologie")
        if not w.technologie:
            st.write("Nie rozpoznano technologii z wersją (strona może je ukrywać – to dobrze).")
        else:
            st.dataframe(pd.DataFrame([{
                "Technologia": t.nazwa, "Wersja": t.wersja or "nieznana", "Skąd wiemy": t.zrodlo,
                "Podatności w NVD": f"https://nvd.nist.gov/vuln/search/results?query={t.produkt_cpe or t.nazwa}"
                                    + (f"+{t.wersja}" if t.wersja else ""),
            } for t in w.technologie]), hide_index=True, width="stretch",
                column_config={"Podatności w NVD": st.column_config.LinkColumn(display_text="szukaj w NVD")})

            produkty = [t.produkt_cpe for t in w.technologie if t.produkt_cpe]
            if produkty and baza_ok:
                cve = cve_dla_produktow(produkty)
                if cve.empty:
                    st.caption("W naszej bazie (CVE z ostatnich 30 dni) nie ma podatności dla tych technologii.")
                else:
                    st.markdown("##### Podatności z naszej bazy dla wykrytych technologii")
                    st.caption("Baza nie przechowuje zakresów wersji, więc sprawdź w opisie, czy dotyczą wykrytej wersji.")
                    st.dataframe(cve, hide_index=True, width="stretch")
            elif produkty:
                st.caption("Baza Neo4j jest wyłączona – pominięto dopasowanie do CVE (`docker start neo4j`).")

        with st.expander("Nagłówki odpowiedzi serwera"):
            st.json(w.naglowki)