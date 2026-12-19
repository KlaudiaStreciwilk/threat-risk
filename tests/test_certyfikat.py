"""Testy weryfikacji certyfikatów SSL/TLS. Nie wymagają internetu: certyfikaty są generowane
w teście, a do sprawdzenia połączenia uruchamiany jest lokalny serwer HTTPS."""
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.scan.certyfikat import WynikCertyfikatu, ocen, pasuje_do_domeny, sprawdz_certyfikat

TERAZ = datetime(2026, 12, 1, tzinfo=timezone.utc)


# ============================ Generowanie certyfikatów ============================
def _klucz(bity=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bity)


def _nazwa(cn, org=None):
    pola = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        pola.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(pola)


UCZELNIA_CA_KLUCZ = _klucz()
UCZELNIA_CA = _nazwa("Testowy Urzad CA", "Testowy Urzad")


def certyfikat(domeny=("przyklad.pl",), od=-30, do=200, samopodpisany=False, bity=2048):
    """Certyfikat ważny od TERAZ+od do TERAZ+do dni, wystawiony przez testowy urząd
    (albo samopodpisany). Zwraca (certyfikat, klucz prywatny)."""
    klucz = _klucz(bity)
    podmiot = _nazwa(domeny[0])
    wystawca, klucz_podpisu = (podmiot, klucz) if samopodpisany else (UCZELNIA_CA, UCZELNIA_CA_KLUCZ)
    cert = (x509.CertificateBuilder()
            .subject_name(podmiot).issuer_name(wystawca)
            .public_key(klucz.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(TERAZ + timedelta(days=od))
            .not_valid_after(TERAZ + timedelta(days=do))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domeny]), critical=False)
            .sign(klucz_podpisu, hashes.SHA256()))
    return cert, klucz


def ocena(cert, host="przyklad.pl", tls="TLSv1.3", zaufany=True, powod=None):
    w = WynikCertyfikatu(host=host, tls=tls, zaufany=zaufany, powod_odrzucenia=powod)
    return ocen(w, cert, TERAZ)


def wagi(w):
    return [p.waga for p in w.problemy]


# ============================ Zgodność z domeną ============================
@pytest.mark.parametrize("host, nazwy, oczekiwane", [
    ("przyklad.pl", ["przyklad.pl"], True),
    ("WWW.Przyklad.pl", ["www.przyklad.pl"], True),
    ("www.przyklad.pl", ["*.przyklad.pl"], True),
    ("przyklad.pl", ["*.przyklad.pl"], False),        # gwiazdka nie obejmuje samej domeny
    ("a.b.przyklad.pl", ["*.przyklad.pl"], False),    # ani dwóch poziomów niżej
    ("zly-przyklad.pl", ["*.przyklad.pl"], False),
    ("inna.pl", ["przyklad.pl", "www.przyklad.pl"], False),
])
def test_pasuje_do_domeny(host, nazwy, oczekiwane):
    assert pasuje_do_domeny(host, nazwy) is oczekiwane


# ============================ Ocena certyfikatu ============================
def test_poprawny_certyfikat_nie_ma_problemow():
    w = ocena(certyfikat()[0])
    assert w.problemy == []
    assert w.wystawca == "Testowy Urzad"
    assert w.klucz == "RSA 2048" and w.algorytm_podpisu == "sha256"
    assert any("zaufany" in z for z in w.zaliczone)


def test_wygasly_certyfikat():
    w = ocena(certyfikat(od=-400, do=-5)[0], zaufany=False, powod="certificate has expired")
    assert w.dni_do_wygasniecia < 0
    assert any("wygasł" in p.opis for p in w.problemy)
    # brak zaufania wynika z wygaśnięcia – nie liczymy tego problemu drugi raz
    assert wagi(w) == ["wysokie"]


def test_certyfikat_jeszcze_niewazny():
    w = ocena(certyfikat(od=3, do=200)[0], zaufany=False)
    assert any("nie jest jeszcze ważny" in p.opis for p in w.problemy)


@pytest.mark.parametrize("dni, waga", [(10, "średnie"), (20, "niskie")])
def test_zblizajace_sie_wygasniecie(dni, waga):
    assert wagi(ocena(certyfikat(do=dni)[0])) == [waga]


def test_certyfikat_dla_innej_domeny():
    w = ocena(certyfikat(domeny=("inna-domena.pl",))[0], host="przyklad.pl", zaufany=False)
    assert w.pasuje_do_domeny is False
    assert any("innej domeny" in p.opis for p in w.problemy)


def test_certyfikat_samopodpisany():
    w = ocena(certyfikat(samopodpisany=True)[0], zaufany=False)
    assert w.samopodpisany is True
    assert any("samopodpisany" in p.opis for p in w.problemy)


@pytest.mark.parametrize("tls", ["TLSv1", "TLSv1.1"])
def test_przestarzaly_tls(tls):
    w = ocena(certyfikat()[0], tls=tls)
    assert wagi(w) == ["wysokie"]


def test_krotki_klucz_rsa():
    w = ocena(certyfikat(bity=1024)[0])
    assert w.klucz == "RSA 1024"
    assert wagi(w) == ["średnie"]


def test_zbyt_dlugi_okres_waznosci():
    assert wagi(ocena(certyfikat(od=-10, do=800)[0])) == ["niskie"]


def test_niezaufany_lancuch_bez_innych_bledow():
    w = ocena(certyfikat()[0], zaufany=False, powod="unable to get local issuer certificate")
    assert wagi(w) == ["wysokie"]
    assert "unable to get local issuer certificate" in w.problemy[0].opis


# ============================ Połączenie (lokalny serwer HTTPS) ============================
@pytest.fixture
def serwer_https(tmp_path):
    """Lokalny serwer HTTPS z samopodpisanym certyfikatem dla adresu 127.0.0.1."""
    cert, klucz = certyfikat(domeny=("127.0.0.1",), od=-1, do=90, samopodpisany=True)
    plik_cert, plik_klucz = tmp_path / "cert.pem", tmp_path / "klucz.pem"
    plik_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    plik_klucz.write_bytes(klucz.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(plik_cert, plik_klucz)

    gniazdo = socket.create_server(("127.0.0.1", 0))
    port = gniazdo.getsockname()[1]
    stop = threading.Event()

    def obsluguj():
        gniazdo.settimeout(0.2)
        while not stop.is_set():
            try:
                polaczenie, _ = gniazdo.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with ctx.wrap_socket(polaczenie, server_side=True) as s:
                    s.recv(1)
            except (ssl.SSLError, OSError):
                pass  # klient z weryfikacją odrzuca certyfikat – to oczekiwane

    watek = threading.Thread(target=obsluguj, daemon=True)
    watek.start()
    yield port
    stop.set()
    watek.join(timeout=2)
    gniazdo.close()


def test_polaczenie_z_samopodpisanym_serwerem(serwer_https):
    w = sprawdz_certyfikat(f"https://127.0.0.1:{serwer_https}")
    assert w.blad is None
    assert w.zaufany is False           # przeglądarka nie zaufałaby takiemu certyfikatowi
    assert w.samopodpisany is True
    assert w.pasuje_do_domeny is True
    assert w.tls in ("TLSv1.2", "TLSv1.3")
    assert any("samopodpisany" in p.opis for p in w.problemy)


def test_brak_https_zwraca_blad_zamiast_wyjatku():
    gniazdo = socket.create_server(("127.0.0.1", 0))
    port = gniazdo.getsockname()[1]
    gniazdo.close()  # port jest wolny – nikt na nim nie nasłuchuje
    w = sprawdz_certyfikat(f"https://127.0.0.1:{port}")
    assert w.blad is not None
    assert w.problemy == []


# ============================ Połączenie z pasywną analizą strony ============================
from types import SimpleNamespace

import requests

import src.scan.pasywna as pasywna

HTML = "<html><head><title>test</title></head><body>ok</body></html>"
NAGLOWKI_WZOROWE = {  # komplet nagłówków bezpieczeństwa – strona bez certyfikatu dostaje 100
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def _strona(adres_koncowy):
    return pasywna.analizuj_odpowiedz("przyklad.pl", adres_koncowy, 200, NAGLOWKI_WZOROWE, [], HTML)


def test_problem_z_certyfikatem_obniza_ocene_strony():
    w = _strona("https://przyklad.pl/")
    assert w.ocena == 100
    pasywna.dodaj_certyfikat(w, ocena(certyfikat(od=-400, do=-5)[0], zaufany=False))
    assert w.ocena == 85                                  # jeden problem wysoki: -15 pkt
    assert any(p.kategoria == "Certyfikat" for p in w.problemy)


def test_niesprawdzony_certyfikat_nie_obniza_oceny():
    w = _strona("https://przyklad.pl/")
    pasywna.dodaj_certyfikat(w, WynikCertyfikatu(host="przyklad.pl", blad="przekroczono czas"))
    assert w.ocena == 100
    assert w.certyfikat.blad == "przekroczono czas"


def test_zly_certyfikat_nie_blokuje_analizy_strony(monkeypatch):
    weryfikacje = []

    def udawane_pobierz(adres, weryfikuj_certyfikat=True):
        weryfikacje.append(weryfikuj_certyfikat)
        if weryfikuj_certyfikat:
            raise requests.exceptions.SSLError("certificate has expired")
        odp = SimpleNamespace(url="https://stara.przyklad.pl/", status_code=200,
                              headers=NAGLOWKI_WZOROWE, raw=SimpleNamespace(headers={}))
        return odp, HTML

    wygasly = certyfikat(domeny=("stara.przyklad.pl",), od=-400, do=-5)[0]
    monkeypatch.setattr(pasywna, "pobierz", udawane_pobierz)
    monkeypatch.setattr(pasywna, "sprawdz_certyfikat",
                        lambda adres: ocena(wygasly, host="stara.przyklad.pl", zaufany=False))

    w = pasywna.analizuj("stara.przyklad.pl")
    assert weryfikacje == [True, False]   # najpierw normalnie, potem bez weryfikacji
    assert w.blad is None                 # strona została przeanalizowana
    assert w.ocena == 85
    assert any("wygasł" in p.opis for p in w.problemy)


def test_strona_bez_https_nie_sprawdza_certyfikatu(monkeypatch):
    odp = SimpleNamespace(url="http://przyklad.pl/", status_code=200, headers={},
                          raw=SimpleNamespace(headers={}))
    monkeypatch.setattr(pasywna, "pobierz", lambda adres, weryfikuj_certyfikat=True: (odp, HTML))

    def nie_powinno_byc_wywolane(adres):
        raise AssertionError("certyfikat sprawdzany dla strony bez HTTPS")
    monkeypatch.setattr(pasywna, "sprawdz_certyfikat", nie_powinno_byc_wywolane)

    w = pasywna.analizuj("http://przyklad.pl")
    assert w.certyfikat is None
    assert any("bez HTTPS" in p.opis for p in w.problemy)


# ============================ Przekroczenie czasu (wolny serwer) ============================
import src.scan.certyfikat as modul_certyfikatu


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def test_przekroczony_czas_przy_sprawdzaniu_zaufania_to_nie_odrzucenie(monkeypatch):
    cert = certyfikat(domeny=("przyklad.pl",))[0]

    def udawane_polacz(host, port, weryfikuj):
        if weryfikuj:
            raise TimeoutError("_ssl.c:1001: The handshake operation timed out")
        return _der(cert), "TLSv1.3", "TLS_AES_256_GCM_SHA384"

    monkeypatch.setattr(modul_certyfikatu, "_polacz", udawane_polacz)
    w = sprawdz_certyfikat("https://przyklad.pl", teraz=TERAZ)
    assert w.blad is None
    assert w.zaufany is None                       # nie sprawdzono, a nie „odrzucony”
    assert not any("nie zaufa" in p.opis for p in w.problemy)


def test_ponowienie_po_przekroczeniu_czasu(monkeypatch):
    cert = certyfikat(domeny=("przyklad.pl",))[0]
    wywolania = []

    def udawane_polacz(host, port, weryfikuj):
        wywolania.append(weryfikuj)
        if len(wywolania) == 1:                    # pierwsza próba – serwer nie zdążył
            raise TimeoutError("timed out")
        return _der(cert), "TLSv1.3", "TLS_AES_256_GCM_SHA384"

    monkeypatch.setattr(modul_certyfikatu, "_polacz", udawane_polacz)
    w = sprawdz_certyfikat("https://przyklad.pl", teraz=TERAZ)
    assert w.blad is None and w.zaufany is True
    assert wywolania == [False, False, True]       # powtórzona tylko nieudana próba


def test_serwer_nie_odpowiada_wcale(monkeypatch):
    def zawsze_za_wolno(host, port, weryfikuj):
        raise TimeoutError("timed out")

    monkeypatch.setattr(modul_certyfikatu, "_polacz", zawsze_za_wolno)
    w = sprawdz_certyfikat("https://przyklad.pl")
    assert "nie odpowiedział" in w.blad
    assert w.problemy == []