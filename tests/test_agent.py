"""Testy agenta AI. Działają bez internetu i bez klucza Gemini:
zamiast prawdziwego modelu podstawiamy "udawany" model, który odpowiada według scenariusza,
a zamiast prawdziwych narzędzi – proste funkcje zwracające gotowe wyniki."""
import socket
from types import SimpleNamespace

import pytest
from google.genai import errors

import src.agent.agent as agent
import src.agent.tools as tools


# ============================ Pomocnicze "atrapy" ============================
def prosba_o_narzedzia(*wywolania):
    """Odpowiedź modelu: 'uruchom te narzędzia'. wywolania = (nazwa, argumenty)."""
    return SimpleNamespace(
        function_calls=[SimpleNamespace(name=n, args=a) for n, a in wywolania],
        candidates=[SimpleNamespace(content="(prośba modelu)")],
        text=None,
    )


def raport(tekst="**Werdykt:** BEZPIECZNA"):
    """Odpowiedź modelu: gotowy raport, bez próśb o narzędzia."""
    return SimpleNamespace(function_calls=None, candidates=[], text=tekst)


def blad_api(kod):
    return errors.APIError(kod, {"error": {"code": kod, "message": "test", "status": "TEST"}})


class UdawanyModel:
    """Zastępuje klienta Gemini. scenariusz = lista kolejnych odpowiedzi;
    przeciazone = modele, które zawsze zwracają podany błąd."""

    def __init__(self, scenariusz, przeciazone=None):
        self.scenariusz = list(scenariusz)
        self.przeciazone = przeciazone or {}
        self.wywolane_modele = []
        self.models = self  # klient.models.generate_content(...)

    def generate_content(self, model, contents, config):
        self.wywolane_modele.append(model)
        if model in self.przeciazone:
            raise blad_api(self.przeciazone[model])
        # w ostatniej rundzie agent zabrania narzędzi – wtedy model musi oddać raport
        tryb = config.tool_config.function_calling_config.mode
        if "NONE" in str(tryb):
            return raport("raport po limicie rund")
        return self.scenariusz.pop(0)


@pytest.fixture
def przygotuj(monkeypatch):
    """Podstawia udawany model i udawane narzędzia. Zwraca funkcję ustawiającą scenariusz."""
    monkeypatch.setattr(agent, "_ostatni_dzialajacy", None)
    monkeypatch.setattr(agent, "_NARZEDZIA_PO_NAZWIE", {
        "sprawdz_dns": lambda adres: {"host": adres, "adresy_ip": ["1.2.3.4"]},
        "sprawdz_certyfikat": lambda adres: {"host": adres, "poprawny": True},
    })

    def ustaw(scenariusz, przeciazone=None):
        model = UdawanyModel(scenariusz, przeciazone)
        monkeypatch.setattr(agent.genai, "Client", lambda **kwargs: model)
        return model

    return ustaw


# ============================ Pętla agenta ============================
def test_agent_uruchamia_narzedzia_wybrane_przez_model(przygotuj):
    przygotuj([
        prosba_o_narzedzia(("sprawdz_dns", {"adres": "przyklad.pl"}),
                           ("sprawdz_certyfikat", {"adres": "przyklad.pl"})),
        raport("**Werdykt:** BEZPIECZNA"),
    ])
    wynik = agent.zbadaj_strone("przyklad.pl")

    assert [k["narzedzie"] for k in wynik["kroki"]] == ["sprawdz_dns", "sprawdz_certyfikat"]
    assert wynik["kroki"][0]["argumenty"] == {"adres": "przyklad.pl"}
    assert wynik["kroki"][0]["wynik"]["adresy_ip"] == ["1.2.3.4"]
    assert wynik["raport"] == "**Werdykt:** BEZPIECZNA"


def test_raport_bez_narzedzi(przygotuj):
    przygotuj([raport("od razu raport")])
    wynik = agent.zbadaj_strone("przyklad.pl")
    assert wynik["kroki"] == []
    assert wynik["raport"] == "od razu raport"


def test_nieznane_narzedzie_nie_przerywa_pracy(przygotuj):
    przygotuj([prosba_o_narzedzia(("hakuj_serwer", {"adres": "x.pl"})), raport()])
    wynik = agent.zbadaj_strone("x.pl")
    assert "nieznane narzędzie" in wynik["kroki"][0]["wynik"]["blad"]
    assert wynik["raport"]


def test_limit_rund_konczy_prace_raportem(przygotuj):
    # model w kółko prosi o narzędzia – agent musi się zatrzymać po MAX_KROKOW rundach
    przygotuj([prosba_o_narzedzia(("sprawdz_dns", {"adres": "x.pl"}))] * 50)
    wynik = agent.zbadaj_strone("x.pl")
    assert len(wynik["kroki"]) == agent.MAX_KROKOW
    assert wynik["raport"] == "raport po limicie rund"


def test_na_krok_dostaje_kazdy_krok(przygotuj):
    przygotuj([prosba_o_narzedzia(("sprawdz_dns", {"adres": "x.pl"}),
                                  ("sprawdz_certyfikat", {"adres": "x.pl"})), raport()])
    widziane = []
    agent.zbadaj_strone("x.pl", na_krok=lambda k: widziane.append(k["narzedzie"]))
    assert widziane == ["sprawdz_dns", "sprawdz_certyfikat"]


# ============================ Zapasowe modele ============================
def test_przechodzi_do_zapasowego_modelu(przygotuj):
    pierwszy, drugi = agent.MODELE[0], agent.MODELE[1]
    przygotuj([raport()], przeciazone={pierwszy: 503})
    wynik = agent.zbadaj_strone("x.pl")
    assert wynik["model"] == drugi


@pytest.mark.parametrize("kod", [500, 504])
def test_blad_serwera_lub_przekroczony_czas_tez_jest_pomijany(przygotuj, kod):
    # 504 = model nie odpowiedział w wyznaczonym czasie (wykryte podczas pomiarów wydajności)
    pierwszy, drugi = agent.MODELE[0], agent.MODELE[1]
    przygotuj([raport()], przeciazone={pierwszy: kod})
    assert agent.zbadaj_strone("x.pl")["model"] == drugi


def test_wycofany_model_404_tez_jest_pomijany(przygotuj):
    pierwszy, drugi = agent.MODELE[0], agent.MODELE[1]
    przygotuj([raport()], przeciazone={pierwszy: 404})
    assert agent.zbadaj_strone("x.pl")["model"] == drugi


def test_zapamietuje_model_ktory_zadzialal(przygotuj):
    pierwszy, drugi = agent.MODELE[0], agent.MODELE[1]
    przygotuj([raport()], przeciazone={pierwszy: 503})
    agent.zbadaj_strone("x.pl")

    model = przygotuj([raport()])  # druga analiza, wszystkie modele już działają
    agent.zbadaj_strone("y.pl")
    assert model.wywolane_modele[0] == drugi  # nie traci czasu na pierwszy model


def test_wszystkie_modele_niedostepne(przygotuj):
    przygotuj([], przeciazone={m: 503 for m in agent.MODELE})
    with pytest.raises(errors.APIError):
        agent.zbadaj_strone("x.pl")


def test_inny_blad_nie_jest_ukrywany(przygotuj):
    # np. zły klucz API (400) – nie ma sensu próbować kolejnych modeli
    model = przygotuj([raport()], przeciazone={agent.MODELE[0]: 400})
    with pytest.raises(errors.APIError):
        agent.zbadaj_strone("x.pl")
    assert len(model.wywolane_modele) == 1


# ============================ Narzędzia (bez internetu) ============================
def test_host_i_domena_z_adresu():
    assert tools._host("https://WWW.Sklep.Przyklad.pl/strona?x=1") == "www.sklep.przyklad.pl"
    assert tools._host("przyklad.pl") == "przyklad.pl"
    assert tools._domena("https://www.sklep.przyklad.pl/strona") == "przyklad.pl"
    assert tools._domena("a.b.example.co.uk") == "example.co.uk"
    assert tools._domena("https://gov.pl/web") == "gov.pl"   # domena będąca jednocześnie końcówką


def test_dns_nieistniejaca_domena(monkeypatch):
    def brak(*args, **kwargs):
        raise socket.gaierror("brak")
    monkeypatch.setattr(tools.socket, "getaddrinfo", brak)
    assert "blad" in tools.sprawdz_dns("nie-ma-takiej-domeny.pl")


def test_wykrywa_przekierowanie_na_inna_domene(monkeypatch):
    strona = SimpleNamespace(blad=None, adres_koncowy="https://inna-domena.com/login",
                             status=200, ocena=80, problemy=[], zaliczone=[], technologie=[])
    monkeypatch.setattr(tools, "analizuj", lambda adres: strona)
    wynik = tools.analizuj_strone("https://bank-przyklad.pl")
    assert wynik["przekierowanie_na_inna_domene"] is True
    assert wynik["https"] is True


def test_bazy_zagrozen_rozroznia_aktywne_wpisy(monkeypatch):
    # sytuacja jak google.com: stare wpisy w URLhaus, żaden nieaktywny, OTX ufa domenie
    monkeypatch.setattr(tools, "_popularne", lambda: {"google.com"})
    monkeypatch.setattr(tools, "sprawdz", lambda adres, popularne: {
        "host": "www.google.com", "popularna_domena": True, "reputacja": None,
        "zgloszenia": [], "urlhaus": {"adresy": 4, "aktywne": 0, "czarne_listy": []},
        "otx_zaufanie": ["Whitelisted domain", None, "Whitelisted domain"], "bledy": {},
    })
    wynik = tools.sprawdz_bazy_zagrozen("https://www.google.com")
    assert wynik["urlhaus_adresy_z_malware"] == 4
    assert wynik["urlhaus_wciaz_aktywne"] == 0
    assert wynik["reputacja_zagrozenia_0_100"] == 0
    assert wynik["poziom"] == "brak zgłoszeń"
    assert wynik["otx_oznacza_jako_zaufana"] == ["Whitelisted domain"]  # bez powtórzeń i pustych


def test_blad_narzedzia_nie_przerywa_programu(monkeypatch):
    def awaria(adres, popularne):
        raise ConnectionError("brak internetu")
    monkeypatch.setattr(tools, "_popularne", lambda: set())
    monkeypatch.setattr(tools, "sprawdz", awaria)
    assert "brak internetu" in tools.sprawdz_bazy_zagrozen("x.pl")["blad"]
