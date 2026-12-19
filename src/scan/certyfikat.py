"""Weryfikacja certyfikatu SSL/TLS strony: zaufanie, ważność, zgodność z domeną,
wersja protokołu TLS, algorytm podpisu i długość klucza.

Sprawdzanie jest pasywne: program nawiązuje zwykłe połączenie HTTPS (takie jak
przeglądarka) i odczytuje certyfikat, który serwer wysyła każdemu odwiedzającemu."""
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

TIMEOUT = 15
PROBY = 2  # przy przekroczeniu czasu próbujemy jeszcze raz (serwery bywają chwilowo wolne)
STARE_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
SLABE_PODPISY = {"md5", "sha1"}
MAKS_OKRES_DNI = 398  # tyle maksymalnie akceptują przeglądarki dla certyfikatów publicznych


@dataclass
class Problem:
    waga: str          # "wysokie" / "średnie" / "niskie"
    kategoria: str
    opis: str
    zalecenie: str


@dataclass
class WynikCertyfikatu:
    host: str
    port: int = 443
    blad: str | None = None             # nie udało się połączyć przez HTTPS
    zaufany: bool | None = None         # czy przeglądarka zaakceptuje certyfikat (None = nie sprawdzono)
    powod_odrzucenia: str | None = None
    wystawca: str | None = None
    podmiot: str | None = None
    nazwy: list = field(default_factory=list)   # domeny, dla których wystawiono certyfikat
    wazny_od: str | None = None
    wazny_do: str | None = None
    dni_do_wygasniecia: int | None = None
    okres_waznosci_dni: int | None = None
    samopodpisany: bool | None = None
    pasuje_do_domeny: bool | None = None
    tls: str | None = None
    szyfr: str | None = None
    klucz: str | None = None
    algorytm_podpisu: str | None = None
    problemy: list = field(default_factory=list)
    zaliczone: list = field(default_factory=list)


# ============================ Funkcje pomocnicze ============================
def _host_port(adres: str):
    """'https://przyklad.pl:8443/x' -> ('przyklad.pl', 8443); domyślnie port 443."""
    if "://" not in adres:
        adres = "https://" + adres
    u = urlparse(adres)
    return (u.hostname or "").lower(), u.port or 443


def _nazwa(nazwa: x509.Name, kolejnosc) -> str:
    for oid in kolejnosc:
        pola = nazwa.get_attributes_for_oid(oid)
        if pola:
            return str(pola[0].value)
    return nazwa.rfc4514_string() or "nieznany"


def _nazwy_domen(cert: x509.Certificate) -> list:
    """Domeny z pola SAN; gdy go brak – nazwa CN (stary sposób zapisu)."""
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        nazwy = san.value.get_values_for_type(x509.DNSName)
        if nazwy:
            return nazwy
    except x509.ExtensionNotFound:
        pass
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return [str(cn[0].value)] if cn else []


def pasuje_do_domeny(host: str, nazwy: list) -> bool:
    """Czy certyfikat obejmuje host. '*.przyklad.pl' pasuje do 'www.przyklad.pl',
    ale nie do 'przyklad.pl' ani 'a.b.przyklad.pl' (tak jak w przeglądarkach)."""
    host = host.lower().rstrip(".")
    for n in nazwy:
        n = n.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*."):
            koncowka = n[1:]                      # ".przyklad.pl"
            poczatek = host[: -len(koncowka)]
            if host.endswith(koncowka) and poczatek and "." not in poczatek:
                return True
    return False


def _opis_klucza(cert: x509.Certificate):
    klucz = cert.public_key()
    if isinstance(klucz, rsa.RSAPublicKey):
        return "RSA", klucz.key_size
    if isinstance(klucz, ec.EllipticCurvePublicKey):
        return "EC", klucz.curve.key_size
    return type(klucz).__name__.replace("PublicKey", ""), None


def _polacz(host: str, port: int, weryfikuj: bool):
    """Nawiązuje połączenie TLS. Bez weryfikacji akceptuje też stare protokoły
    i złe certyfikaty – po to, żeby móc je odczytać i opisać."""
    if weryfikuj:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            szyfr = s.cipher()
            return s.getpeercert(binary_form=True), s.version(), szyfr[0] if szyfr else None


def _polacz_z_ponowieniem(host: str, port: int, weryfikuj: bool):
    """Jak _polacz, ale przy przekroczeniu czasu próbuje ponownie."""
    for proba in range(PROBY):
        try:
            return _polacz(host, port, weryfikuj)
        except TimeoutError:
            if proba == PROBY - 1:
                raise


# ============================ Ocena certyfikatu ============================
def ocen(w: WynikCertyfikatu, cert: x509.Certificate, teraz: datetime | None = None):
    """Uzupełnia wynik o dane certyfikatu oraz listę problemów i zaliczonych sprawdzeń.
    Nie łączy się z siecią, więc można ją testować na sztucznych certyfikatach."""
    teraz = teraz or datetime.now(timezone.utc)
    od, do = cert.not_valid_before_utc, cert.not_valid_after_utc

    w.wystawca = _nazwa(cert.issuer, (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME))
    w.podmiot = _nazwa(cert.subject, (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME))
    w.nazwy = _nazwy_domen(cert)
    w.wazny_od, w.wazny_do = od.date().isoformat(), do.date().isoformat()
    w.dni_do_wygasniecia = (do - teraz).days
    w.okres_waznosci_dni = (do - od).days
    w.samopodpisany = cert.issuer == cert.subject
    w.pasuje_do_domeny = pasuje_do_domeny(w.host, w.nazwy)
    typ, bity = _opis_klucza(cert)
    w.klucz = f"{typ} {bity}" if bity else typ
    hash_ = cert.signature_hash_algorithm
    w.algorytm_podpisu = hash_.name if hash_ else "brak (np. Ed25519)"

    def problem(waga, opis, zalecenie):
        w.problemy.append(Problem(waga, "Certyfikat", opis, zalecenie))

    # --- ważność ---
    if teraz > do:
        problem("wysokie", f"Certyfikat wygasł {-w.dni_do_wygasniecia} dni temu ({w.wazny_do}).",
                "Odnów certyfikat (np. bezpłatnie w Let's Encrypt) i włącz automatyczne odnawianie.")
    elif teraz < od:
        problem("wysokie", f"Certyfikat nie jest jeszcze ważny (ważny od {w.wazny_od}).",
                "Sprawdź datę na serwerze i poprawność zainstalowanego certyfikatu.")
    elif w.dni_do_wygasniecia < 14:
        problem("średnie", f"Certyfikat wygasa za {w.dni_do_wygasniecia} dni ({w.wazny_do}).",
                "Odnów certyfikat jak najszybciej; najlepiej ustaw automatyczne odnawianie.")
    elif w.dni_do_wygasniecia < 30:
        problem("niskie", f"Certyfikat wygasa za {w.dni_do_wygasniecia} dni ({w.wazny_do}).",
                "Zaplanuj odnowienie certyfikatu.")
    else:
        w.zaliczone.append(f"Certyfikat ważny jeszcze {w.dni_do_wygasniecia} dni (do {w.wazny_do})")

    # --- zgodność z domeną i wystawca ---
    if not w.pasuje_do_domeny:
        problem("wysokie", f"Certyfikat wystawiono dla innej domeny: {', '.join(w.nazwy[:3]) or 'brak nazw'}.",
                "Użyj certyfikatu, który obejmuje tę domenę (pole SAN).")
    else:
        w.zaliczone.append("Certyfikat pasuje do domeny")
    if w.samopodpisany:
        problem("wysokie", "Certyfikat jest samopodpisany – przeglądarka wyświetli ostrzeżenie.",
                "Użyj certyfikatu wystawionego przez zaufany urząd (np. Let's Encrypt).")

    # --- protokół i kryptografia ---
    if w.tls in STARE_TLS:
        problem("wysokie", f"Serwer używa przestarzałego protokołu {w.tls}, podatnego na znane ataki.",
                "Wyłącz SSL, TLS 1.0 i 1.1; pozostaw TLS 1.2 i 1.3.")
    elif w.tls:
        w.zaliczone.append(f"Nowoczesny protokół {w.tls.replace('TLSv', 'TLS ')}")
    if w.algorytm_podpisu in SLABE_PODPISY:
        problem("wysokie", f"Słaby algorytm podpisu certyfikatu ({w.algorytm_podpisu.upper()}).",
                "Wystaw nowy certyfikat podpisany algorytmem SHA-256 lub silniejszym.")
    if typ == "RSA" and bity and bity < 2048:
        problem("średnie", f"Za krótki klucz RSA ({bity} bitów).",
                "Użyj klucza RSA co najmniej 2048-bitowego lub klucza EC.")
    if w.okres_waznosci_dni > MAKS_OKRES_DNI:
        problem("niskie", f"Okres ważności certyfikatu ({w.okres_waznosci_dni} dni) przekracza "
                          f"{MAKS_OKRES_DNI} dni akceptowane przez przeglądarki dla certyfikatów publicznych.",
                "Używaj certyfikatów o krótszym okresie ważności i odnawiaj je automatycznie.")

    # --- zaufanie (łańcuch certyfikatów) ---
    if w.zaufany:
        w.zaliczone.append(f"Certyfikat zaufany (wystawca: {w.wystawca})")
    elif w.zaufany is False and not any(p.waga == "wysokie" for p in w.problemy):
        # nie liczymy drugi raz problemu już opisanego wyżej (np. wygasłego certyfikatu)
        problem("wysokie", f"Przeglądarka nie zaufa certyfikatowi: {w.powod_odrzucenia}.",
                "Zainstaluj pełny łańcuch certyfikatów (z certyfikatami pośrednimi) od zaufanego urzędu.")
    return w


def sprawdz_certyfikat(adres: str, teraz: datetime | None = None) -> WynikCertyfikatu:
    """Pobiera certyfikat strony i ocenia go. Zwraca wynik zamiast przerywać program."""
    host, port = _host_port(adres)
    w = WynikCertyfikatu(host=host, port=port)
    try:
        der, w.tls, w.szyfr = _polacz_z_ponowieniem(host, port, weryfikuj=False)
    except TimeoutError:
        w.blad = f"serwer nie odpowiedział w ciągu {TIMEOUT} s (próbowano {PROBY} razy)"
        return w
    except OSError as e:  # obejmuje też błędy SSL
        w.blad = f"nie udało się nawiązać połączenia HTTPS: {e}"
        return w

    try:
        _polacz_z_ponowieniem(host, port, weryfikuj=True)  # tak, jak zrobiłaby to przeglądarka
        w.zaufany = True
    except ssl.SSLCertVerificationError as e:
        w.zaufany, w.powod_odrzucenia = False, e.verify_message
    except ssl.SSLError as e:          # np. serwer z protokołem, którego przeglądarka nie przyjmie
        w.zaufany, w.powod_odrzucenia = False, str(e)
    except OSError:                    # przekroczony czas lub zerwane połączenie – to nie odrzucenie
        w.zaufany = None

    return ocen(w, x509.load_der_x509_certificate(der), teraz)


if __name__ == "__main__":
    # strony testowe badssl.com celowo mają różne błędy certyfikatów
    for strona in ["https://www.google.com",
                   "https://expired.badssl.com",
                   "https://wrong.host.badssl.com",
                   "https://self-signed.badssl.com",
                   "https://untrusted-root.badssl.com",
                   "https://tls-v1-0.badssl.com:1010",
                   "https://sha256.badssl.com"]:
        w = sprawdz_certyfikat(strona)
        print("=" * 70)
        print(strona)
        if w.blad:
            print("  BŁĄD:", w.blad)
            continue
        print(f"  zaufany: {w.zaufany}  | TLS: {w.tls}  | wystawca: {w.wystawca}")
        print(f"  ważny do: {w.wazny_do} ({w.dni_do_wygasniecia} dni)  | klucz: {w.klucz}"
              f"  | podpis: {w.algorytm_podpisu}")
        for p in w.problemy:
            print(f"  [{p.waga}] {p.opis}")
        for z in w.zaliczone:
            print(f"  [OK] {z}")