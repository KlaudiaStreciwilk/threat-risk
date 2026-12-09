"""Pasywna analiza struktury stron WWW i porównanie ich zabezpieczeń."""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # katalog projektu, żeby działał import src
from src.scan.pasywna import analizuj  # noqa: E402

from baza import zapytanie, polaczenie  # noqa: E402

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
    "formularze, ładowane skrypty i wersje użytych technologii. Wpisz jeden lub kilka adresów, "
    "każdy w osobnej linii, żeby je porównać."
)
st.info(
    "Analiza jest **pasywna**: wykonuje jedno zwykłe wejście na stronę (żądanie GET), tak jak przeglądarka. "
    "Nie wysyła ataków, nie zgaduje ukrytych adresów i nie przegląda podstron. "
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
    with st.spinner("Pobieram strony..."):
        st.session_state["wyniki"] = [analiza(a) for a in adresy]

wyniki = st.session_state.get("wyniki")
if not wyniki:
    st.stop()

# ============================ Porównanie ============================
st.subheader("Porównanie")
wiersze = []
for w in wyniki:
    zlicz = {k: sum(p.waga == k for p in w.problemy) for k in IKONY_WAG}
    wiersze.append({
        "Strona": w.adres_koncowy or w.adres,
        "Ocena (0–100)": ocena_slownie(w.ocena),
        "HTTPS": "–" if w.blad else ("✅" if w.adres_koncowy.startswith("https://") else "❌"),
        "🔴 wysokie": zlicz["wysokie"],
        "🟠 średnie": zlicz["średnie"],
        "🟡 niskie": zlicz["niskie"],
        "Technologie": ", ".join(f"{t.nazwa} {t.wersja or ''}".strip() for t in w.technologie),
        "Uwagi": w.blad or "",
    })
st.dataframe(pd.DataFrame(wiersze), hide_index=True, width="stretch")
st.caption("Ocena: 100 minus punkty za problemy (wysokie 15, średnie 8, niskie 3). Im wyżej, tym lepiej.")

# ============================ Szczegóły ============================
baza_ok = czy_baza_dziala()
zakladki = st.tabs([(w.adres_koncowy or w.adres)[:40] for w in wyniki])
for zakladka, w in zip(zakladki, wyniki):
    with zakladka:
        if w.blad:
            st.error(f"Nie udało się pobrać strony: {w.blad}")
            continue

        k1, k2, k3 = st.columns(3)
        k1.metric("Ocena", w.ocena)
        k2.metric("Kod odpowiedzi", w.status)
        k3.metric("Znalezione problemy", len(w.problemy))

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
