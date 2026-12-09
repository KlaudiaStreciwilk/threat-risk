"""Testy pasywnej analizy strony – na sztucznych odpowiedziach, bez połączenia z siecią."""
import pandas as pd
import pytest

from src.scan.pasywna import analizuj_odpowiedz, normalizuj_adres

BEZPIECZNE_NAGLOWKI = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def wynik(naglowki=None, html="<html></html>", adres="https://strona.pl/", cookies=()):
    return analizuj_odpowiedz(adres, adres, 200, naglowki or {}, list(cookies), html)


def opisy(w):
    return " | ".join(p.opis for p in w.problemy)


def test_dobrze_skonfigurowana_strona_ma_pelna_ocene():
    w = wynik(BEZPIECZNE_NAGLOWKI)
    assert w.problemy == []
    assert w.ocena == 100


def test_brak_https_to_problem_wysoki():
    w = wynik(adres="http://strona.pl/")
    assert any(p.waga == "wysokie" and "HTTPS" in p.opis for p in w.problemy)


def test_brak_naglowkow_obniza_ocene():
    assert wynik({}).ocena < wynik(BEZPIECZNE_NAGLOWKI).ocena


def test_ujawniona_wersja_serwera():
    w = wynik({**BEZPIECZNE_NAGLOWKI, "Server": "nginx/1.18.0"})
    assert "ujawnia wersję" in opisy(w)
    assert any(t.nazwa == "nginx" and t.wersja == "1.18.0" for t in w.technologie)


def test_csp_z_unsafe_inline():
    naglowki = {**BEZPIECZNE_NAGLOWKI, "Content-Security-Policy": "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"}
    assert "unsafe-inline" in opisy(wynik(naglowki))


def test_ciasteczko_sesyjne_bez_flag():
    w = wynik(BEZPIECZNE_NAGLOWKI, cookies=["PHPSESSID=abc; path=/"])
    p = [p for p in w.problemy if p.kategoria == "Ciasteczka"]
    assert p and p[0].waga == "średnie"
    assert wynik(BEZPIECZNE_NAGLOWKI, cookies=["sid=1; Secure; HttpOnly; SameSite=Lax"]).problemy == []


def test_haslo_wysylane_przez_http():
    html = '<form action="http://strona.pl/login" method="post"><input type="password"></form>'
    w = wynik(BEZPIECZNE_NAGLOWKI, html=html)
    assert any(p.kategoria == "Formularze" and p.waga == "wysokie" for p in w.problemy)


def test_mieszana_tresc_i_brak_sri():
    html = '<script src="http://cdn.obcy.com/jquery-3.4.1.min.js"></script>'
    w = wynik(BEZPIECZNE_NAGLOWKI, html=html)
    assert "Mieszana treść" in opisy(w)
    assert "integrity" in opisy(w)
    assert any(t.nazwa == "jQuery" and t.wersja == "3.4.1" for t in w.technologie)


def test_wordpress_z_meta_generator():
    html = '<meta name="generator" content="WordPress 6.2.1">'
    w = wynik(BEZPIECZNE_NAGLOWKI, html=html)
    assert any(t.nazwa == "WordPress" and t.wersja == "6.2.1" and t.produkt_cpe == "wordpress" for t in w.technologie)


def test_normalizacja_adresu():
    assert normalizuj_adres("przyklad.pl") == "https://przyklad.pl"
    assert normalizuj_adres(" http://a.pl/x ") == "http://a.pl/x"


# ==================== Reputacja domeny z publicznych baz ====================
from datetime import datetime, timezone  # noqa: E402

from src.scan.bazy_publiczne import host_z_adresu, reputacja_z_zgloszen  # noqa: E402


def zgloszenie(zrodlo="ThreatFox", pewnosc=1.0, aktor=False, malware=True, nr=1, dni=0):
    teraz = datetime.now(timezone.utc) - pd.Timedelta(days=dni)
    return {"zrodlo": zrodlo, "report_id": f"{zrodlo}-{nr}", "pewnosc": pewnosc,
            "aktor": aktor, "malware": malware, "data": teraz.isoformat()}


def test_brak_zgloszen_to_brak_reputacji():
    assert reputacja_z_zgloszen("czysta.pl", [], False) is None


def test_dwa_zrodla_podnosza_reputacje():
    jedno = reputacja_z_zgloszen("zla.pl", [zgloszenie()], False)["reputacja"]
    dwa = reputacja_z_zgloszen("zla.pl", [zgloszenie(), zgloszenie("OTX", 0.7)], False)["reputacja"]
    assert dwa > jedno


def test_popularna_domena_dostaje_kare():
    z = [zgloszenie(), zgloszenie("OTX", 0.7)]
    zwykla = reputacja_z_zgloszen("zla.pl", z, False)["reputacja"]
    popularna = reputacja_z_zgloszen("booking.com", z, True)["reputacja"]
    assert popularna == pytest.approx(zwykla * 0.2, abs=0.1)


def test_stare_zgloszenie_slabnie():
    swieze = reputacja_z_zgloszen("zla.pl", [zgloszenie(dni=0)], False)["reputacja"]
    stare = reputacja_z_zgloszen("zla.pl", [zgloszenie(dni=28)], False)["reputacja"]
    # po dwóch okresach połowicznego zaniku świeżość spada z 1 do 0,625
    assert stare == pytest.approx(swieze * 0.625, abs=0.2)


def test_host_z_adresu():
    assert host_z_adresu("https://Sub.Strona.pl/logowanie?x=1") == "sub.strona.pl"
    assert host_z_adresu("strona.pl") == "strona.pl"
