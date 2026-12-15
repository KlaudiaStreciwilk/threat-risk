"""Agent AI: samodzielna ocena strony na podstawie kilku źródeł, z raportem i uzasadnieniem."""
import re
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # katalog projektu, żeby działał import src
from src.agent.agent import zbadaj_strone  # noqa: E402

st.set_page_config(page_title="Agent AI", page_icon="🤖", layout="wide")

OPISY = {
    "sprawdz_dns": "Sprawdzenie, czy domena istnieje (DNS)",
    "sprawdz_wiek_domeny": "Wiek domeny (RDAP)",
    "sprawdz_certyfikat": "Certyfikat HTTPS",
    "sprawdz_bazy_zagrozen": "Bazy zagrożeń (ThreatFox, URLhaus, OTX) i popularność (Tranco)",
    "analizuj_strone": "Pasywna analiza strony (nagłówki, ciasteczka, technologie)",
}
WERDYKTY = {"BEZPIECZNA": st.success, "PODEJRZANA": st.warning, "ZŁOŚLIWA": st.error}
PRZYKLADY = ["google.com", "expired.badssl.com", "magento.ink"]


def ustaw(wartosc):
    st.session_state["agent_adres"] = wartosc


# ============================ Nagłówek ============================
st.title("🤖 Agent AI – ocena strony")
st.write(
    "Agent sam decyduje, które źródła sprawdzić: DNS, wiek domeny, certyfikat, bazy zagrożeń "
    "i konfigurację strony. Na końcu waży zebrane dowody i pisze krótki raport z werdyktem i uzasadnieniem."
)
st.info(
    "Raport pisze model językowy Gemini na podstawie wyników narzędzi. Wszystkie surowe dane "
    "są widoczne poniżej raportu, więc każdy wniosek można sprawdzić. Ocena agenta jest "
    "pomocą w analizie, a nie ostatecznym rozstrzygnięciem.",
    icon="ℹ️",
)

st.text_input("Adres strony", key="agent_adres", placeholder="np. https://przyklad.pl")
przyciski = st.columns([1, 2, 2, 2])
przyciski[0].caption("Przykłady:")
for kolumna, przyklad in zip(przyciski[1:], PRZYKLADY):
    kolumna.button(przyklad, on_click=ustaw, args=(przyklad,))

if st.button("Zbadaj", type="primary"):
    adres = st.session_state.get("agent_adres", "").strip()
    if not adres:
        st.warning("Wpisz adres strony.")
        st.stop()

    with st.status("Agent pracuje...", expanded=True) as status:
        def na_krok(k):
            st.write(f"✅ {OPISY.get(k['narzedzie'], k['narzedzie'])} – {k['czas_s']} s")

        try:
            wynik = zbadaj_strone(adres, na_krok=na_krok)
        except Exception as e:
            status.update(label="Agent nie dokończył pracy", state="error")
            st.error(f"Błąd: {e}")
            st.stop()
        status.update(label=f"Gotowe w {wynik['czas_s']} s (model: {wynik['model']})",
                      state="complete", expanded=False)
    st.session_state["agent_wynik"] = wynik

# ============================ Raport ============================
wynik = st.session_state.get("agent_wynik")
if not wynik:
    st.stop()

st.divider()
st.subheader(f"Raport: {wynik['adres']}")

dopasowanie = re.search(r"Werdykt:\**\s*(BEZPIECZNA|PODEJRZANA|ZŁOŚLIWA)", wynik["raport"], re.IGNORECASE)
if dopasowanie:
    werdykt = dopasowanie.group(1).upper()
    WERDYKTY[werdykt](f"Werdykt agenta: **{werdykt}**")

st.markdown(wynik["raport"])
st.caption(f"Model: {wynik['model']} · czas analizy: {wynik['czas_s']} s · "
           f"liczba sprawdzeń: {len(wynik['kroki'])}")

# ============================ Kroki agenta ============================
with st.expander("Co sprawdzał agent – krok po kroku"):
    st.dataframe(pd.DataFrame([{
        "Runda": k["runda"],
        "Narzędzie": OPISY.get(k["narzedzie"], k["narzedzie"]),
        "Czas [s]": k["czas_s"],
        "Błąd": k["wynik"].get("blad", ""),
    } for k in wynik["kroki"]]), hide_index=True, width="stretch")

    for k in wynik["kroki"]:
        st.markdown(f"**{OPISY.get(k['narzedzie'], k['narzedzie'])}**")
        st.json(k["wynik"], expanded=False)