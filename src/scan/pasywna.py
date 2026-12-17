"""Pasywna analiza struktury strony WWW – to samo, co widać w narzędziu „Zbadaj” przeglądarki.

Wykonuje jedno zwykłe żądanie GET (tak jak przeglądarka przy wejściu na stronę)
i ocenia wyłącznie to, co serwer sam odesłał: nagłówki, ciasteczka, kod HTML
oraz certyfikat SSL/TLS. Nie wysyła żadnych ładunków, nie zgaduje adresów,
nie przeszukuje podstron.

Jeśli certyfikat jest niepoprawny (np. wygasł), stronę pobieramy drugi raz bez
weryfikacji certyfikatu – tak jak użytkownik, który w przeglądarce kliknie
„przejdź mimo to” – żeby ocenić resztę konfiguracji. Problem z certyfikatem
i tak trafia na listę problemów.
"""
import re
import warnings
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests
from urllib3.exceptions import InsecureRequestWarning

from src.scan.certyfikat import sprawdz_certyfikat

USER_AGENT = "Mozilla/5.0 (pasywna analiza naglowkow; projekt edukacyjny threat-risk)"
TIMEOUT = 15
MAKS_ROZMIAR = 3 * 1024 * 1024  # czytamy najwyżej 3 MB HTML

WAGI = {"wysokie": 15, "średnie": 8, "niskie": 3}

# Nazwa technologii -> nazwa produktu w CPE (tak jak zapisuje ją NVD i nasza baza)
CPE_PRODUKT = {
    "jQuery": "jquery",
    "jQuery UI": "jquery_ui",
    "Bootstrap": "bootstrap",
    "AngularJS": "angular.js",
    "Angular": "angular",
    "React": "react",
    "Vue.js": "vue.js",
    "Lodash": "lodash",
    "Moment.js": "moment",
    "WordPress": "wordpress",
    "Joomla": "joomla\\!",
    "Drupal": "drupal",
    "nginx": "nginx",
    "Apache": "http_server",
    "Microsoft IIS": "internet_information_services",
    "PHP": "php",
    "ASP.NET": "asp.net",
    "Express": "express",
}

# Biblioteki JS rozpoznawane po nazwie pliku w adresie skryptu
WZORY_SKRYPTOW = [
    ("jQuery UI", re.compile(r"jquery[.-]ui[.-]?(\d+\.\d+(?:\.\d+)?)?", re.I)),
    ("jQuery", re.compile(r"jquery(?:[.-]|/)(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jQuery", re.compile(r"jquery(?:\.min)?\.js", re.I)),
    ("Bootstrap", re.compile(r"bootstrap(?:[.-]|/)(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Bootstrap", re.compile(r"bootstrap(?:\.bundle)?(?:\.min)?\.js", re.I)),
    ("AngularJS", re.compile(r"angular(?:js)?(?:[.-]|/)(1\.\d+(?:\.\d+)?)", re.I)),
    ("Vue.js", re.compile(r"vue(?:[.-]|/|@)(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("React", re.compile(r"react(?:-dom)?(?:[.-]|/|@)(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Lodash", re.compile(r"lodash(?:[.-]|/|@)(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Moment.js", re.compile(r"moment(?:[.-]|/|@)(\d+\.\d+(?:\.\d+)?)", re.I)),
]

WERSJA = re.compile(r"(\d+(?:\.\d+){1,3})")


@dataclass
class Problem:
    kategoria: str
    waga: str          # wysokie / średnie / niskie
    opis: str
    zalecenie: str


@dataclass
class Technologia:
    nazwa: str
    wersja: str | None
    zrodlo: str

    @property
    def produkt_cpe(self):
        return CPE_PRODUKT.get(self.nazwa)


@dataclass
class Wynik:
    adres: str
    adres_koncowy: str = ""
    status: int | None = None
    blad: str | None = None
    naglowki: dict = field(default_factory=dict)
    problemy: list = field(default_factory=list)
    technologie: list = field(default_factory=list)
    zaliczone: list = field(default_factory=list)
    certyfikat: object = None   # WynikCertyfikatu z modułu certyfikat.py

    @property
    def ocena(self):
        """0–100: im wyżej, tym lepiej zabezpieczona struktura strony."""
        if self.blad:
            return None
        return max(0, 100 - sum(WAGI[p.waga] for p in self.problemy))


# ============================ Parser HTML ============================
class _Parser(HTMLParser):
    """Zbiera z HTML tylko to, co potrzebne do oceny: skrypty, zasoby, formularze, meta."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skrypty = []        # (src, integrity)
        self.zasoby = []         # adresy obrazów, stylów, ramek...
        self.formularze = []     # (action, method, czy_haslo)
        self.generator = None
        self._formularz = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.skrypty.append((a["src"], a.get("integrity", "")))
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.zasoby.append(a["href"])
        elif tag in ("img", "iframe", "audio", "video", "source", "embed") and a.get("src"):
            self.zasoby.append(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")
        elif tag == "form":
            self._formularz = [a.get("action", ""), a.get("method", "get").lower(), False]
            self.formularze.append(self._formularz)
        elif tag == "input" and a.get("type", "").lower() == "password":
            if self._formularz is not None:
                self._formularz[2] = True
            else:
                self.formularze.append(["", "", True])

    def handle_endtag(self, tag):
        if tag == "form":
            self._formularz = None


# ============================ Pobranie ============================
def normalizuj_adres(adres):
    adres = adres.strip()
    if not re.match(r"^https?://", adres, re.I):
        adres = "https://" + adres
    if not urlparse(adres).hostname:
        raise ValueError(f"Niepoprawny adres: {adres}")
    return adres


def pobierz(adres, weryfikuj_certyfikat=True):
    """Jedno żądanie GET, jak zwykłe wejście na stronę. Zwraca (odpowiedź, html)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", InsecureRequestWarning)
        odp = requests.get(adres, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT,
                           allow_redirects=True, stream=True, verify=weryfikuj_certyfikat)
    tresc = odp.raw.read(MAKS_ROZMIAR, decode_content=True)
    odp.close()
    kodowanie = odp.encoding or "utf-8"
    return odp, tresc.decode(kodowanie, errors="replace")


# ============================ Reguły oceny ============================
def sprawdz_naglowki(naglowki, https):
    """Nagłówki bezpieczeństwa. `naglowki` – słownik z kluczami małymi literami."""
    problemy, ok = [], []

    if not https:
        problemy.append(Problem("Szyfrowanie", "wysokie", "Strona działa bez HTTPS.",
                                "Włącz HTTPS i przekierowanie z HTTP."))
    else:
        ok.append("Połączenie szyfrowane (HTTPS)")
        hsts = naglowki.get("strict-transport-security", "")
        if not hsts:
            problemy.append(Problem("Szyfrowanie", "średnie", "Brak nagłówka Strict-Transport-Security (HSTS).",
                                    "Dodaj: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15_552_000:
                problemy.append(Problem("Szyfrowanie", "niskie", "HSTS ma krótki czas ważności (< 180 dni).",
                                        "Ustaw max-age na co najmniej 31536000 (rok)."))
            else:
                ok.append("HSTS włączony")

    csp = naglowki.get("content-security-policy", "")
    if not csp:
        problemy.append(Problem("Nagłówki", "średnie", "Brak Content-Security-Policy – brak ochrony przed XSS.",
                                "Zdefiniuj politykę CSP, np. default-src 'self'."))
    else:
        dyrektywy = {d.strip().split(" ", 1)[0]: d for d in csp.lower().split(";") if d.strip()}
        skrypty = dyrektywy.get("script-src", dyrektywy.get("default-src", ""))
        if "'unsafe-inline'" in skrypty:
            problemy.append(Problem("Nagłówki", "niskie", "CSP pozwala na 'unsafe-inline' – słabsza ochrona przed XSS.",
                                    "Zastąp 'unsafe-inline' nonce lub hashami skryptów."))
        else:
            ok.append("Content-Security-Policy ustawiona")

    if not naglowki.get("x-frame-options") and "frame-ancestors" not in csp:
        problemy.append(Problem("Nagłówki", "średnie", "Brak ochrony przed osadzaniem w ramce (clickjacking).",
                                "Dodaj X-Frame-Options: DENY lub CSP frame-ancestors 'none'."))
    else:
        ok.append("Ochrona przed clickjackingiem")

    if naglowki.get("x-content-type-options", "").lower() != "nosniff":
        problemy.append(Problem("Nagłówki", "niskie", "Brak X-Content-Type-Options: nosniff.",
                                "Dodaj X-Content-Type-Options: nosniff."))
    else:
        ok.append("X-Content-Type-Options: nosniff")

    if not naglowki.get("referrer-policy"):
        problemy.append(Problem("Nagłówki", "niskie", "Brak Referrer-Policy.",
                                "Dodaj Referrer-Policy: strict-origin-when-cross-origin."))
    else:
        ok.append("Referrer-Policy ustawiona")

    for nazwa in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        wartosc = naglowki.get(nazwa, "")
        if WERSJA.search(wartosc):
            problemy.append(Problem("Ujawnianie informacji", "niskie",
                                    f"Nagłówek {nazwa} ujawnia wersję oprogramowania: „{wartosc}”.",
                                    "Ukryj numer wersji w konfiguracji serwera."))
    return problemy, ok


def sprawdz_ciasteczka(set_cookie_lista, https):
    problemy = []
    for linia in set_cookie_lista:
        nazwa = linia.split("=", 1)[0].strip()
        atrybuty = linia.lower()
        braki = []
        if https and "secure" not in atrybuty:
            braki.append("Secure")
        if "httponly" not in atrybuty:
            braki.append("HttpOnly")
        if "samesite" not in atrybuty:
            braki.append("SameSite")
        if braki:
            sesyjne = re.search(r"sess|sid|token|auth|login", nazwa, re.I)
            problemy.append(Problem("Ciasteczka", "średnie" if sesyjne else "niskie",
                                    f"Ciasteczko „{nazwa}” nie ma flag: {', '.join(braki)}.",
                                    "Ustaw flagi Secure, HttpOnly i SameSite=Lax/Strict."))
    return problemy


def sprawdz_html(parser, adres_koncowy):
    problemy, ok = [], []
    https = adres_koncowy.lower().startswith("https://")
    host = urlparse(adres_koncowy).hostname or ""

    if https:
        mieszane = [u for u in [s for s, _ in parser.skrypty] + parser.zasoby
                    if u.lower().startswith("http://")]
        if mieszane:
            problemy.append(Problem("Treść", "średnie",
                                    f"Mieszana treść: {len(mieszane)} zasobów ładowanych przez HTTP (np. {mieszane[0]}).",
                                    "Ładuj wszystkie zasoby przez HTTPS."))

    bez_sri = []
    for src, integrity in parser.skrypty:
        pelny = urljoin(adres_koncowy, src)
        h = urlparse(pelny).hostname or ""
        if h and h != host and not h.endswith("." + host) and not integrity:
            bez_sri.append(h)
    if bez_sri:
        problemy.append(Problem("Treść", "niskie",
                                f"{len(bez_sri)} zewnętrznych skryptów bez atrybutu integrity (SRI), np. z {bez_sri[0]}.",
                                "Dodaj integrity=\"sha384-...\" i crossorigin do skryptów z CDN."))
    elif parser.skrypty:
        ok.append("Zewnętrzne skrypty zabezpieczone SRI lub brak zewnętrznych skryptów")

    for action, metoda, haslo in parser.formularze:
        cel = urljoin(adres_koncowy, action) if action else adres_koncowy
        if haslo and not cel.lower().startswith("https://"):
            problemy.append(Problem("Formularze", "wysokie", "Pole hasła wysyłane bez szyfrowania (HTTP).",
                                    "Formularz logowania musi wysyłać dane przez HTTPS."))
        elif cel.lower().startswith("http://") and https:
            problemy.append(Problem("Formularze", "średnie", f"Formularz wysyła dane przez HTTP: {cel}",
                                    "Zmień adres action na HTTPS."))
        if haslo and metoda == "get":
            problemy.append(Problem("Formularze", "średnie", "Formularz z hasłem używa metody GET (hasło trafi do adresu URL).",
                                    "Użyj method=\"post\"."))
    return problemy, ok


def wykryj_technologie(parser, naglowki):
    znalezione = {}

    def dodaj(nazwa, wersja, zrodlo):
        stare = znalezione.get(nazwa)
        if stare is None or (wersja and not stare.wersja):
            znalezione[nazwa] = Technologia(nazwa, wersja, zrodlo)

    for src, _ in parser.skrypty:
        for nazwa, wzor in WZORY_SKRYPTOW:
            m = wzor.search(src)
            if m:
                dodaj(nazwa, m.group(1) if m.groups() else None, "plik skryptu")
                break
        if "/wp-content/" in src or "/wp-includes/" in src:
            dodaj("WordPress", None, "ścieżki plików")

    if parser.generator:
        g = parser.generator
        w = WERSJA.search(g)
        for nazwa in ("WordPress", "Joomla", "Drupal"):
            if nazwa.lower() in g.lower():
                dodaj(nazwa, w.group(1) if w else None, "meta generator")

    serwer = naglowki.get("server", "")
    for wzor, nazwa in ((r"nginx", "nginx"), (r"apache", "Apache"), (r"microsoft-iis", "Microsoft IIS")):
        if re.search(wzor, serwer, re.I):
            w = WERSJA.search(serwer)
            dodaj(nazwa, w.group(1) if w else None, "nagłówek Server")

    zasilane = naglowki.get("x-powered-by", "")
    for wzor, nazwa in ((r"php", "PHP"), (r"asp\.net", "ASP.NET"), (r"express", "Express")):
        if re.search(wzor, zasilane, re.I):
            w = WERSJA.search(zasilane)
            dodaj(nazwa, w.group(1) if w else None, "nagłówek X-Powered-By")

    return list(znalezione.values())


# ============================ Całość ============================
def analizuj_odpowiedz(adres, adres_koncowy, status, naglowki, set_cookie, html):
    """Ocena na podstawie już pobranych danych – bez sieci, więc łatwa do testowania."""
    naglowki = {k.lower(): v for k, v in naglowki.items()}
    https = adres_koncowy.lower().startswith("https://")
    parser = _Parser()
    parser.feed(html)

    wynik = Wynik(adres=adres, adres_koncowy=adres_koncowy, status=status, naglowki=naglowki)
    p1, ok1 = sprawdz_naglowki(naglowki, https)
    p2 = sprawdz_ciasteczka(set_cookie, https)
    p3, ok3 = sprawdz_html(parser, adres_koncowy)
    wynik.problemy = p1 + p2 + p3
    wynik.zaliczone = ok1 + ok3
    wynik.technologie = wykryj_technologie(parser, naglowki)
    return wynik


def dodaj_certyfikat(wynik, cert):
    """Dołącza wynik weryfikacji certyfikatu: jego problemy obniżają ocenę konfiguracji."""
    wynik.certyfikat = cert
    if cert.blad:
        return  # nie udało się sprawdzić (np. przekroczony czas) – nie karzemy za to strony
    wynik.problemy += [Problem(p.kategoria, p.waga, p.opis, p.zalecenie) for p in cert.problemy]
    wynik.zaliczone += cert.zaliczone


def analizuj(adres, sprawdzaj_certyfikat=True):
    try:
        adres = normalizuj_adres(adres)
    except ValueError as e:
        return Wynik(adres=adres, blad=str(e))
    try:
        odp, html = pobierz(adres)
    except requests.exceptions.SSLError:
        # certyfikat odrzucony – pobieramy jeszcze raz bez weryfikacji, żeby ocenić resztę strony
        try:
            odp, html = pobierz(adres, weryfikuj_certyfikat=False)
        except requests.RequestException as e:
            return Wynik(adres=adres, blad=str(e))
    except requests.RequestException as e:
        return Wynik(adres=adres, blad=str(e))

    set_cookie = odp.raw.headers.getlist("Set-Cookie") if hasattr(odp.raw.headers, "getlist") else []
    wynik = analizuj_odpowiedz(adres, odp.url, odp.status_code, dict(odp.headers), set_cookie, html)
    if sprawdzaj_certyfikat and wynik.adres_koncowy.lower().startswith("https://"):
        dodaj_certyfikat(wynik, sprawdz_certyfikat(wynik.adres_koncowy))
    return wynik