"""Kontrola wycieku danych (data leakage) w klasyfikatorze istotności komunikatów.

Sprawdza, czy zbiór testowy nie zawiera opisów takich samych lub prawie takich samych
jak w zbiorze uczącym, i czy wynik modelu nie jest przez to zawyżony:
  1. wspólne identyfikatory CVE i identyczne opisy w obu zbiorach,
  2. opisy identyczne po ujednoliceniu (wielkość liter, liczby, numery wersji),
  3. dla każdego opisu testowego – najbardziej podobny opis uczący (podobieństwo 0–1),
  4. wynik modelu osobno na opisach z „bliźniakiem” w zbiorze uczącym i bez niego,
  5. „model pamięciowy”, który kopiuje etykietę najbardziej podobnego opisu uczącego,
  6. walidacja krzyżowa z podziałem losowym i z podziałem grupowym, w którym podobne
     opisy trafiają zawsze razem do nauki albo razem do testu,
  7. wyciek etykiety: część opisów (np. Oracle) zawiera w treści ocenę CVSS, z której
     powstała etykieta – model trenowany jest drugi raz na tekstach bez tych fragmentów.

Uruchomienie (po prepare_data.py):  python -m src.model.kontrola_wycieku
"""
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import Pipeline

KATALOG = Path(__file__).resolve().parents[2]
PROC_DIR = KATALOG / "data" / "processed"
FIG_DIR = KATALOG / "figures"
PROGI = [0.95, 0.9, 0.8, 0.7]   # od jakiego podobieństwa uznajemy opisy za „bliźniaki”
PROG_GRUP = 0.8                 # próg łączenia opisów w grupy przy podziale grupowym


# ============================ Model (identyczny jak w baseline.py) ============================
def zbuduj_model():
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_df=0.9,
                                  sublinear_tf=True, stop_words="english")),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000)),
    ])


def metryki(y, proba, prog=0.5):
    y = np.asarray(y)
    pred = (np.asarray(proba) >= prog).astype(int)
    wynik = {"n": len(y), "krytycznych": int(y.sum()),
             "precyzja": precision_score(y, pred, zero_division=0),
             "czulosc": recall_score(y, pred, zero_division=0),
             "f1": f1_score(y, pred, zero_division=0)}
    if 0 < y.sum() < len(y):  # AUC ma sens tylko, gdy są obie klasy
        wynik["roc_auc"] = roc_auc_score(y, proba)
        wynik["pr_auc"] = average_precision_score(y, proba)
    return {k: round(v, 3) if isinstance(v, float) else v for k, v in wynik.items()}


# ============================ Podobieństwo opisów ============================
def ujednolic(tekst: str) -> str:
    """Usuwa różnice bez znaczenia: wielkość liter, liczby i numery wersji, interpunkcję."""
    t = tekst.lower()
    t = re.sub(r"\b\d+(\.\d+)*\b", "0", t)  # samodzielne liczby i wersje, np. 3.4.1
    t = re.sub(r"[^a-z0 ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


WZORY_CVSS = [
    r"CVSS\s*(v?\d(\.\d)?)?\s*Base\s*Score:?\s*\d+(\.\d)?\s*(\([^)]*\))?\.?",  # CVSS 3.1 Base Score 6.3 (...)
    r"CVSS\s*Vector:?\s*\(?CVSS:\d\.\d/[A-Z:/]+\)?\.?",                       # CVSS Vector: (CVSS:3.1/AV:L/...)
    r"\(?CVSS:\d\.\d/[A-Z:/]+\)?",                                              # sam wektor
]


def zawiera_cvss(tekst: str) -> bool:
    return bool(re.search(r"CVSS|Base Score|\bAV:[NALP]/", tekst, re.I))


def usun_cvss(tekst: str) -> str:
    """Wycina z opisu ocenę i wektor CVSS – czyli informację, z której powstała etykieta."""
    for wzor in WZORY_CVSS:
        tekst = re.sub(wzor, " ", tekst, flags=re.I)
    return re.sub(r"\s+", " ", tekst).strip()


def wektoryzuj(*zbiory):
    """Wspólna reprezentacja TF-IDF dla kilku zbiorów tekstów (wektory o długości 1)."""
    vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
    vec.fit(pd.concat(zbiory))
    return [vec.transform(z) for z in zbiory]


def najblizsi_sasiedzi(A, B, pomin_siebie=False, paczka=500):
    """Dla każdego wiersza A: indeks i podobieństwo kosinusowe najbardziej podobnego wiersza B.
    Liczone w paczkach, żeby nie zabrakło pamięci."""
    indeksy = np.empty(A.shape[0], dtype=int)
    podobienstwa = np.empty(A.shape[0])
    for start in range(0, A.shape[0], paczka):
        S = (A[start:start + paczka] @ B.T).toarray()
        if pomin_siebie:
            S[np.arange(S.shape[0]), np.arange(start, start + S.shape[0])] = -1
        indeksy[start:start + paczka] = S.argmax(axis=1)
        podobienstwa[start:start + paczka] = S.max(axis=1)
    return indeksy, podobienstwa


def grupy_podobnych(X, prog=PROG_GRUP, paczka=500):
    """Łączy opisy o podobieństwie >= prog w grupy (spójne składowe grafu podobieństwa).
    Jeśli A jest podobne do B, a B do C, to A, B i C trafiają do jednej grupy."""
    wiersze, kolumny = [], []
    for start in range(0, X.shape[0], paczka):
        S = (X[start:start + paczka] @ X.T).toarray()
        r, c = np.nonzero(S >= prog)
        wiersze.append(r + start)
        kolumny.append(c)
    r, c = np.concatenate(wiersze), np.concatenate(kolumny)
    graf = coo_matrix((np.ones(len(r)), (r, c)), shape=(X.shape[0], X.shape[0]))
    _, etykiety = connected_components(graf, directed=False)
    return etykiety


# ============================ Walidacja krzyżowa ============================
def walidacja_krzyzowa(df, grupy=None, k=5):
    """Średnia i odchylenie metryk w k-krotnej walidacji: losowej albo grupowej."""
    if grupy is None:
        podzialy = StratifiedKFold(k, shuffle=True, random_state=42).split(df["text"], df["label"])
    else:
        podzialy = StratifiedGroupKFold(k, shuffle=True, random_state=42).split(
            df["text"], df["label"], grupy)
    wyniki = []
    for nauka, test in podzialy:
        model = zbuduj_model().fit(df["text"].iloc[nauka], df["label"].iloc[nauka])
        proba = model.predict_proba(df["text"].iloc[test])[:, 1]
        wyniki.append(metryki(df["label"].iloc[test], proba))
    w = pd.DataFrame(wyniki)[["f1", "precyzja", "czulosc", "roc_auc", "pr_auc"]]
    return w.mean().round(3), w.std().round(3)


# ============================ Całość ============================
def kontrola(train, test, z_walidacja=True, wykres=True):
    raport = {}
    print(f"Zbiór uczący: {len(train)} opisów, testowy: {len(test)} opisów\n")

    # 1–2. Te same identyfikatory i te same teksty
    wspolne_id = set(train["id"]) & set(test["id"])
    wspolne_teksty = set(train["text"]) & set(test["text"])
    uj_train = set(train["text"].map(ujednolic))
    test_uj = test["text"].map(ujednolic)
    wspolne_ujednolicone = int(test_uj.isin(uj_train).sum())
    raport.update(wspolne_id=len(wspolne_id), wspolne_teksty=len(wspolne_teksty),
                  wspolne_po_ujednoliceniu=wspolne_ujednolicone)
    print("=== 1. Bezpośrednie powtórzenia ===")
    print(f"Wspólne identyfikatory CVE:        {len(wspolne_id)}")
    print(f"Identyczne opisy:                  {len(wspolne_teksty)}")
    print(f"Identyczne po ujednoliceniu tekstu: {wspolne_ujednolicone}"
          "  (różnią się tylko liczbami, wersjami, wielkością liter)")

    # 3. Najbardziej podobny opis uczący dla każdego testowego
    X_train, X_test = wektoryzuj(train["text"], test["text"])
    idx, podob = najblizsi_sasiedzi(X_test, X_train)
    test = test.assign(podobienstwo=podob, sasiad_id=train["id"].values[idx],
                       sasiad_label=train["label"].values[idx], sasiad_text=train["text"].values[idx])

    print("\n=== 2. Podobieństwo do najbliższego opisu uczącego ===")
    print(f"Mediana: {np.median(podob):.3f}, 90. percentyl: {np.percentile(podob, 90):.3f}, "
          f"maksimum: {podob.max():.3f}")
    progi = []
    for p in PROGI:
        bliz = test[test["podobienstwo"] >= p]
        zgodne = (bliz["sasiad_label"] == bliz["label"]).mean() if len(bliz) else float("nan")
        progi.append({"prog": p, "liczba": len(bliz), "udzial_proc": round(100 * len(bliz) / len(test), 1),
                      "ta_sama_etykieta_proc": round(100 * zgodne, 1) if len(bliz) else None})
    progi = pd.DataFrame(progi)
    print(progi.to_string(index=False))
    raport["progi"] = progi.to_dict("records")

    print("\nPrzykłady najbardziej podobnych par (test | uczący):")
    for _, r in test.nlargest(3, "podobienstwo").iterrows():
        print(f"  [{r['podobienstwo']:.3f}] {r['id']} (etykieta {r['label']}) | "
              f"{r['sasiad_id']} (etykieta {r['sasiad_label']})")
        print(f"     T: {r['text'][:140]}")
        print(f"     U: {r['sasiad_text'][:140]}")

    # 4. Wynik modelu na całym teście i na opisach bez „bliźniaka”
    model = zbuduj_model().fit(train["text"], train["label"])
    test = test.assign(proba=model.predict_proba(test["text"])[:, 1])
    wiersze = [{"zbior_testowy": "cały", **metryki(test["label"], test["proba"])}]
    for p in [0.9, 0.8, 0.7]:
        czesc = test[test["podobienstwo"] < p]
        wiersze.append({"zbior_testowy": f"bez bliźniaków (podob. < {p})",
                        **metryki(czesc["label"], czesc["proba"])})
        bliz = test[test["podobienstwo"] >= p]
        if bliz["label"].nunique() == 2:
            wiersze.append({"zbior_testowy": f"tylko bliźniaki (podob. >= {p})",
                            **metryki(bliz["label"], bliz["proba"])})
    # 5. Model „pamięciowy”: etykieta najbardziej podobnego opisu uczącego
    wiersze.append({"zbior_testowy": "model pamięciowy (kopiuje etykietę sąsiada)",
                    **metryki(test["label"], test["sasiad_label"])})
    porownanie = pd.DataFrame(wiersze)
    print("\n=== 3. Wynik modelu TF-IDF na różnych częściach zbioru testowego ===")
    print(porownanie.to_string(index=False))
    raport["porownanie"] = porownanie.to_dict("records")

    # 6. Walidacja krzyżowa: losowa vs grupowa
    if z_walidacja:
        calosc = pd.concat([train, test[train.columns]], ignore_index=True)
        (X_all,) = wektoryzuj(calosc["text"])
        grupy = grupy_podobnych(X_all)
        liczebnosc = pd.Series(grupy).value_counts()
        print(f"\n=== 4. Walidacja krzyżowa (5 podziałów) ===")
        print(f"Grupy podobnych opisów (podob. >= {PROG_GRUP}): {len(liczebnosc)} grup, "
              f"w tym {int((liczebnosc > 1).sum())} z więcej niż jednym opisem; największa: {liczebnosc.max()}")
        sr_l, odch_l = walidacja_krzyzowa(calosc)
        sr_g, odch_g = walidacja_krzyzowa(calosc, grupy)
        walidacja = pd.DataFrame({
            "podzial_losowy": sr_l.astype(str) + " ± " + odch_l.astype(str),
            "podzial_grupowy": sr_g.astype(str) + " ± " + odch_g.astype(str),
            "roznica": (sr_g - sr_l).round(3),
        })
        print(walidacja.to_string())
        raport["walidacja"] = {"losowy": sr_l.to_dict(), "losowy_odch": odch_l.to_dict(),
                               "grupowy": sr_g.to_dict(), "grupowy_odch": odch_g.to_dict(),
                               "liczba_grup": int(len(liczebnosc)),
                               "grupy_wieloelementowe": int((liczebnosc > 1).sum()),
                               "najwieksza_grupa": int(liczebnosc.max())}

    # 7. Wyciek etykiety: ocena CVSS zapisana w samym opisie
    z_cvss_tr, z_cvss_te = train["text"].map(zawiera_cvss), test["text"].map(zawiera_cvss)
    czyste_tr, czyste_te = train["text"].map(usun_cvss), test["text"].map(usun_cvss)
    pozostalo = int(czyste_te.map(zawiera_cvss).sum())
    model_czysty = zbuduj_model().fit(czyste_tr, train["label"])
    proba_czysta = model_czysty.predict_proba(czyste_te)[:, 1]
    cvss = pd.DataFrame([
        {"wariant": "oryginalne opisy", "czesc": "cały test", **metryki(test["label"], test["proba"])},
        {"wariant": "oryginalne opisy", "czesc": "opisy z CVSS w treści",
         **metryki(test["label"][z_cvss_te], test["proba"][z_cvss_te])},
        {"wariant": "opisy bez CVSS", "czesc": "cały test", **metryki(test["label"], proba_czysta)},
        {"wariant": "opisy bez CVSS", "czesc": "opisy z CVSS w treści",
         **metryki(test["label"][z_cvss_te], proba_czysta[z_cvss_te.values])},
    ])
    print("\n=== 5. Wyciek etykiety: ocena CVSS zapisana w treści opisu ===")
    print(f"Opisy z oceną CVSS w treści: uczące {int(z_cvss_tr.sum())} ({100 * z_cvss_tr.mean():.1f}%), "
          f"testowe {int(z_cvss_te.sum())} ({100 * z_cvss_te.mean():.1f}%); "
          f"po wycięciu pozostało: {pozostalo}")
    print(cvss.to_string(index=False))
    raport["cvss_w_tresci"] = {"uczace": int(z_cvss_tr.sum()), "testowe": int(z_cvss_te.sum()),
                               "pozostalo_po_wycieciu": pozostalo, "wyniki": cvss.to_dict("records")}

    if wykres:
        _wykres(test["podobienstwo"])
    return raport, test


def _wykres(podob):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    FIG_DIR.mkdir(exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 3.6))
    ax.hist(podob, bins=40, color="#4C72B0", edgecolor="white")
    for p, styl in [(0.9, "--"), (0.8, ":")]:
        ax.axvline(p, color="#C44E52", linestyle=styl, label=f"próg {p}")
    ax.set_xlabel("Podobieństwo do najbliższego opisu ze zbioru uczącego")
    ax.set_ylabel("Liczba opisów testowych")
    ax.legend()
    fig.tight_layout()
    fig.savefig(FIG_DIR / "wyciek_podobienstwo.png", dpi=200)
    plt.close(fig)
    print(f"\nWykres zapisano: {FIG_DIR / 'wyciek_podobienstwo.png'}")


if __name__ == "__main__":
    train = pd.read_csv(PROC_DIR / "clf_train.csv")
    test = pd.read_csv(PROC_DIR / "clf_test.csv")
    raport, test_z_podobienstwem = kontrola(train, test)

    test_z_podobienstwem.drop(columns=["sasiad_text"]).to_csv(
        PROC_DIR / "wyciek_test_podobienstwo.csv", index=False, encoding="utf-8")
    with open(PROC_DIR / "wyciek_raport.json", "w", encoding="utf-8") as f:
        json.dump(raport, f, ensure_ascii=False, indent=2, default=str)
    print(f"Szczegóły zapisano w {PROC_DIR / 'wyciek_raport.json'}")
