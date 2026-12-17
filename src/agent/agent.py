"""Agent AI: sam wybiera narzędzia, sprawdza stronę i pisze raport z uzasadnieniem."""
import os
import time

from dotenv import load_dotenv
from google import genai
from google.genai import errors, types

from src.agent.tools import NARZEDZIA

load_dotenv()

# Kolejność prób: najpierw model z .env (albo najnowszy), potem zapasowe
MODELE = list(dict.fromkeys([
    os.getenv("GEMINI_MODEL", "gemini-3.8-flash"),
    "gemini-3.7-flash",
    "gemini-3.6-flash",
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
]))
MAX_KROKOW = 6  # ile razy agent może sięgnąć po narzędzia, zanim musi napisać raport

INSTRUKCJA = """Jesteś analitykiem bezpieczeństwa. Użytkownik podaje adres strony WWW,
a Ty oceniasz, czy wejście na nią jest bezpieczne.

Zasady pracy:
- Zbieraj dowody narzędziami. Zwykle warto użyć wszystkich. Możesz pominąć narzędzie,
  jeśli wcześniejszy wynik czyni je zbędnym (np. domena nie istnieje w DNS).
- Opieraj się wyłącznie na wynikach narzędzi. Niczego nie zmyślaj. Jeśli narzędzie
  zwróciło błąd, napisz to i oceń, co ten błąd może oznaczać.
- Nie ufaj jednemu źródłu, tylko ważysz dowody:
  * mocne sygnały zagrożenia: aktywne adresy w URLhaus, wpisy na czarnych listach
    (Spamhaus, SURBL), wysoka reputacja zagrożenia z ThreatFox/OTX, domena młodsza
    niż 30 dni, niepoprawny lub wygasły certyfikat, przekierowanie na inną domenę;
  * sygnały łagodzące: domena w Tranco top 100k, oznaczenie przez OTX jako zaufana,
    domena działająca od lat, wyłącznie stare (nieaktywne) wpisy w URLhaus –
    popularne serwisy często są nadużywane do hostowania złośliwych linków;
  * słaba konfiguracja (brak nagłówków bezpieczeństwa) to słabość strony,
    a nie dowód, że jest złośliwa.
- Brak zgłoszeń w bazach nie jest gwarancją bezpieczeństwa.
- Podawaj wartości dokładnie tak, jak zwróciły je narzędzia. Jeśli w URLhaus są wpisy,
  ale żaden nie jest aktywny, napisz to wprost (np. „4 stare wpisy, 0 aktywnych”),
  a nie „brak wpisów”.

Raport napisz po polsku, w markdown, zwięźle (do ok. 250 słów), w formacie:
**Werdykt:** BEZPIECZNA / PODEJRZANA / ZŁOŚLIWA
**Pewność:** niska / średnia / wysoka
**Uzasadnienie:** 3–6 punktów; każdy z konkretną wartością i źródłem,
np. „domena zarejestrowana 3 dni temu (RDAP)”.
**Zalecenie:** jedno–dwa zdania dla zwykłego użytkownika.
"""

_NARZEDZIA_PO_NAZWIE = {f.__name__: f for f in NARZEDZIA}
_ostatni_dzialajacy = None  # model, który ostatnio odpowiedział – od niego zaczynamy następnym razem


def _konfiguracja(pozwol_na_narzedzia: bool):
    return types.GenerateContentConfig(
        system_instruction=INSTRUKCJA,
        tools=NARZEDZIA,
        # Narzędzia uruchamia nasz kod, a nie biblioteka – dzięki temu zapisujemy każdy krok
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        tool_config=types.ToolConfig(function_calling_config=types.FunctionCallingConfig(
            mode="AUTO" if pozwol_na_narzedzia else "NONE")),
    )


def _zapytaj(client, modele, rozmowa, config):
    """Próbuje kolejnych modeli, gdy któryś jest wycofany (404), przeciążony (503)
    albo wyczerpał limit (429)."""
    ostatni_blad = None
    for model in modele:
        try:
            return model, client.models.generate_content(
                model=model, contents=rozmowa, config=config)
        except errors.APIError as e:
            if e.code not in (404, 429, 500, 503, 504):
                raise  # inne błędy (np. zły klucz) pokazujemy od razu
            print(f"  [{model} niedostępny ({e.code}), próbuję następnego]")
            ostatni_blad = e
    raise ostatni_blad


def zbadaj_strone(adres: str, na_krok=None) -> dict:
    """Uruchamia agenta. Zwraca raport oraz listę wykonanych kroków.
    na_krok – opcjonalna funkcja wywoływana po każdym kroku (podgląd na żywo w panelu)."""
    global _ostatni_dzialajacy
    client = genai.Client(
        api_key=os.getenv("GEMINI_API_KEY"),
        # bez ukrytych ponowień: przy przeciążeniu od razu przechodzimy do zapasowego modelu
        http_options=types.HttpOptions(
            retry_options=types.HttpRetryOptions(attempts=1),
            timeout=60_000,  # maks. 60 s na jedną odpowiedź modelu
        ),
    )
    rozmowa = [types.Content(role="user", parts=[types.Part(text=f"Zbadaj stronę: {adres}")])]
    kroki = []

    modele = list(MODELE)
    if _ostatni_dzialajacy in modele:  # zacznij od modelu, który ostatnio zadziałał
        modele.remove(_ostatni_dzialajacy)
        modele.insert(0, _ostatni_dzialajacy)
    model = modele[0]
    start_calosci = time.perf_counter()

    for numer in range(MAX_KROKOW + 1):
        ostatni = numer == MAX_KROKOW  # w ostatniej rundzie agent musi już napisać raport
        model, odp = _zapytaj(client, modele, rozmowa, _konfiguracja(not ostatni))
        modele = modele[modele.index(model):]  # dalej zaczynamy od modelu, który zadziałał
        _ostatni_dzialajacy = model

        wywolania = odp.function_calls
        if not wywolania:
            return {"adres": adres, "raport": odp.text, "kroki": kroki, "model": model,
                    "czas_s": round(time.perf_counter() - start_calosci, 1)}

        rozmowa.append(odp.candidates[0].content)  # zapamiętujemy, o co agent poprosił
        odpowiedzi = []
        for w in wywolania:
            argumenty = dict(w.args or {})
            f = _NARZEDZIA_PO_NAZWIE.get(w.name)
            t0 = time.perf_counter()
            wynik = f(**argumenty) if f else {"blad": f"nieznane narzędzie {w.name}"}
            kroki.append({"runda": numer + 1, "narzedzie": w.name, "argumenty": argumenty,
                          "wynik": wynik, "czas_s": round(time.perf_counter() - t0, 2)})
            if na_krok:
                na_krok(kroki[-1])
            odpowiedzi.append(types.Part.from_function_response(
                name=w.name, response={"wynik": wynik}))
        rozmowa.append(types.Content(role="user", parts=odpowiedzi))

    return {"adres": adres, "raport": "Agent nie przygotował raportu.", "kroki": kroki,
            "model": model, "czas_s": round(time.perf_counter() - start_calosci, 1)}


if __name__ == "__main__":
    for strona in ["https://www.google.com", "https://expired.badssl.com"]:
        wynik = zbadaj_strone(strona)
        print("=" * 60)
        print(f"{strona}   (model: {wynik['model']}, czas: {wynik['czas_s']} s)")
        print("Kroki agenta:")
        for k in wynik["kroki"]:
            print(f"  runda {k['runda']}: {k['narzedzie']}({k['argumenty']})  [{k['czas_s']} s]")
        print()
        print(wynik["raport"])