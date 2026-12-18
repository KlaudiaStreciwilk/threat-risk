"""Testy porównania reputacji z VirusTotal i AbuseIPDB (bez internetu)."""
from src.risk.porownanie_reputacji import Pamiec, odczytaj_abuse, odczytaj_vt


def test_odczyt_odpowiedzi_virustotal():
    odp = {"data": {"attributes": {"last_analysis_stats": {
        "malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 25}}}}
    w = odczytaj_vt(odp)
    assert w == {"vt_zlosliwe": 7, "vt_podejrzane": 1, "vt_silnikow": 93, "vt_znany": True}


def test_obiekt_nieznany_virustotal():
    w = odczytaj_vt(None)  # odpowiedź 404 – VirusTotal nie zna obiektu
    assert w["vt_zlosliwe"] == 0 and w["vt_znany"] is False


def test_odczyt_odpowiedzi_abuseipdb():
    w = odczytaj_abuse({"data": {"abuseConfidenceScore": 85, "totalReports": 42}})
    assert w == {"abuse_ocena": 85, "abuse_zgloszen": 42}
    assert odczytaj_abuse(None)["abuse_ocena"] is None


def test_pamiec_odpowiedzi_przetrwa_ponowne_uruchomienie(tmp_path):
    plik = tmp_path / "pamiec.json"
    Pamiec(plik).zapisz("vt|przyklad.pl", {"data": {"x": 1}})
    druga = Pamiec(plik)  # nowy obiekt czyta to, co zapisał poprzedni
    assert druga.get("vt|przyklad.pl") == {"data": {"x": 1}}
    assert "vt|inna.pl" not in druga.dane