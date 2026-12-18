"""Testy kontroli wycieku danych w klasyfikatorze."""
from pathlib import Path

import pandas as pd
import pytest

from src.model.kontrola_wycieku import (grupy_podobnych, najblizsi_sasiedzi, ujednolic, usun_cvss,
                                       wektoryzuj, zawiera_cvss)

PROC = Path(__file__).resolve().parents[1] / "data" / "processed"


# ============================ Funkcje pomocnicze ============================
def test_ujednolicenie_usuwa_numery_wersji_i_wielkosc_liter():
    a = "The Contact Form plugin for WordPress is vulnerable in versions up to 3.4.1."
    b = "the contact form plugin for wordpress is vulnerable in versions up to 5.0"
    assert ujednolic(a) == ujednolic(b)


def test_ujednolicenie_nie_zmienia_nazw_z_cyframi():
    assert ujednolic("plugin100 error") != ujednolic("plugin7 error")


def test_najblizszy_sasiad_to_najbardziej_podobny_opis():
    uczace = pd.Series(["sql injection in login form", "buffer overflow in image parser",
                        "cross site scripting in comments"])
    testowe = pd.Series(["buffer overflow in the image parser", "xss cross site scripting comments"])
    X_u, X_t = wektoryzuj(uczace, testowe)
    idx, podob = najblizsi_sasiedzi(X_t, X_u)
    assert list(idx) == [1, 2]
    assert all(0 < p <= 1 + 1e-9 for p in podob)  # tolerancja na zaokrąglenia


def test_identyczny_opis_ma_podobienstwo_1():
    teksty = pd.Series(["remote code execution in upload handler"] * 2)
    X, = wektoryzuj(teksty)
    _, podob = najblizsi_sasiedzi(X[:1], X[1:])
    assert podob[0] == pytest.approx(1.0)


def test_grupy_lacza_podobne_opisy_przechodnio():
    teksty = pd.Series([
        "the alpha plugin for wordpress is vulnerable to stored cross site scripting",
        "the beta plugin for wordpress is vulnerable to stored cross site scripting",
        "the gamma plugin for wordpress is vulnerable to stored cross site scripting",
        "heap overflow in kernel network driver allows privilege escalation",
    ])
    X, = wektoryzuj(teksty)
    grupy = grupy_podobnych(X, prog=0.5)
    assert grupy[0] == grupy[1] == grupy[2]   # szablon WordPress = jedna grupa
    assert grupy[3] != grupy[0]                # zupełnie inny opis = osobna grupa


def test_usuwanie_oceny_cvss_z_opisu_oracle():
    opis = ("Difficult to exploit vulnerability allows low privileged attacker to compromise Tools. "
            "CVSS 3.1 Base Score 6.3 (Confidentiality and Integrity impacts).  "
            "CVSS Vector: (CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N).")
    assert zawiera_cvss(opis)
    czysty = usun_cvss(opis)
    assert not zawiera_cvss(czysty)
    assert czysty.startswith("Difficult to exploit vulnerability allows low privileged attacker")


def test_opis_bez_cvss_pozostaje_bez_zmian():
    opis = "SQL injection in the login form allows remote attackers to read the database."
    assert not zawiera_cvss(opis)
    assert usun_cvss(opis) == opis


# ============================ Rzeczywisty podział danych ============================
@pytest.fixture(scope="module")
def zbiory():
    if not (PROC / "clf_train.csv").exists() or not (PROC / "clf_test.csv").exists():
        pytest.skip("brak plików clf_train.csv / clf_test.csv (uruchom src.model.prepare_data)")
    return pd.read_csv(PROC / "clf_train.csv"), pd.read_csv(PROC / "clf_test.csv")


def test_zaden_cve_nie_jest_w_obu_zbiorach(zbiory):
    train, test = zbiory
    assert not set(train["id"]) & set(test["id"])


def test_zaden_opis_nie_jest_w_obu_zbiorach(zbiory):
    train, test = zbiory
    assert not set(train["text"]) & set(test["text"])
