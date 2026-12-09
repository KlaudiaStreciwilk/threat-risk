# Sprawdzanie bezpieczeństwa strony WWW

Moduł odpowiada na dwa pytania o dowolną stronę:

1. **Jak dobrze jest zabezpieczona?** Ocenia pasywnie jej strukturę, czyli to, co widać w narzędziu „Zbadaj” w przeglądarce.
2. **Czy jest znana jako złośliwa?** Szuka jej w publicznych bazach zagrożeń i liczy jej reputację.

Kod:

| Plik | Rola |
|---|---|
| [src/scan/pasywna.py](../src/scan/pasywna.py) | analiza struktury strony (nagłówki, ciasteczka, HTML, technologie) |
| [src/scan/bazy_publiczne.py](../src/scan/bazy_publiczne.py) | zapytania do ThreatFox, URLhaus i OTX oraz reputacja domeny |
| [src/risk/ioc_reputation.py](../src/risk/ioc_reputation.py) | wzór reputacji (funkcja `ocen`), wspólny dla całego projektu |
| [app/pages/4_Analiza_strony.py](../app/pages/4_Analiza_strony.py) | strona „Analiza strony” w panelu |
| [tests/test_pasywna.py](../tests/test_pasywna.py) | testy (bez dostępu do sieci) |

---

## 1. Zakres dozwolonego użycia danych

> Poniższe zestawienie to opis przyjętych w projekcie zasad, a nie porada prawna.

### 1.1. Badana strona

Narzędzie robi dokładnie to samo, co przeglądarka przy zwykłym wejściu na stronę:

- wysyła **jedno** żądanie `GET` na adres podany przez użytkownika,
- czyta odpowiedź (nagłówki, ciasteczka, kod HTML do 3 MB) i ocenia ją lokalnie,
- **nie** wysyła exploitów, ładunków testowych (np. `' OR 1=1`, `<script>`) ani niestandardowych żądań,
- **nie** zgaduje ukrytych adresów (`/admin`, `/.git`), nie skanuje portów i nie przegląda podstron,
- **nie** loguje się i nie omija żadnych zabezpieczeń,
- przedstawia się w nagłówku `User-Agent` jako narzędzie analityczne,
- **nie** zapisuje kodu strony na dysku ani w bazie Neo4j. Wynik istnieje tylko w trakcie sesji.

Dlaczego to jest dopuszczalne:

- **Kodeks karny, art. 267 § 1** karze uzyskanie dostępu do informacji przez *przełamanie albo ominięcie zabezpieczenia*. Kod HTML i nagłówki publicznej strony serwer wysyła każdemu odwiedzającemu, więc niczego się tu nie przełamuje.
- **Art. 268a i 269a k.k.** dotyczą zakłócania pracy systemu. Jedno zwykłe żądanie nie obciąża serwera bardziej niż jedna wizyta człowieka.
- **Prawo autorskie, art. 26³** dopuszcza eksplorację tekstów i danych (TDM) z rozpowszechnionych utworów, o ile uprawniony jej nie zastrzegł. Narzędzie i tak nie kopiuje treści strony. Analizuje tylko jej konfigurację techniczną (nagłówki, obecność formularzy, nazwy bibliotek) i niczego nie przechowuje.

Granice. Narzędzie **nie** służy do:

- sprawdzania, czy luka faktycznie da się wykorzystać. Do tego trzeba testu penetracyjnego, a na test potrzebna jest pisemna zgoda właściciela strony,
- masowego, automatycznego skanowania wielu stron. Panel przyjmuje najwyżej 10 adresów naraz, a wyniki są zapamiętywane na 5–10 minut, żeby nie wysyłać powtórnych żądań.

### 1.2. Publiczne bazy zagrożeń

O domenę pytamy tylko oficjalne API baz, nie samą stronę. Do bazy trafia jedynie nazwa domeny.

| Źródło | Co daje | Warunki użycia |
|---|---|---|
| **ThreatFox** (abuse.ch) | wskaźniki kompromitacji (IoC) z poziomem pewności i nazwą malware | Wymagany klucz `Auth-Key`. FAQ podaje licencję CC0, ale [Terms of Use](https://abuse.ch/terms-of-use/) ograniczają bezpłatny dostęp do wolumenów typowych dla użytku niekomercyjnego. Użytek komercyjny wymaga współpracy z abuse.ch lub licencji Spamhaus. Projekt akademicki mieści się w użytku niekomercyjnym. |
| **URLhaus** (abuse.ch) | adresy rozsyłające malware oraz obecność na czarnych listach Spamhaus DBL i SURBL | jak ThreatFox, ten sam klucz |
| **AlienVault OTX** (LevelBlue) | raporty (pulsy), w których pojawia się domena, rodziny malware, grupy APT, oznaczenie domen zaufanych | [OTX EULA](https://levelblue.com/terms/otx-eula): licencja niewyłączna i odwołalna. Nie wolno udostępniać OTX jako usługi innym ani rozpowszechniać prywatnych wskaźników. Wynik pokazujemy tylko użytkownikowi panelu. |
| **NVD** (NIST) | podatności CVE dla wykrytych technologii | dane publiczne. NIST prosi o informację: *„This product uses the NVD API but is not endorsed or certified by the NVD.”* |
| **Tranco** | lista najpopularniejszych domen (do kary za popularność) | bezpłatna, z prośbą o cytowanie (Le Pochat i in., NDSS 2019) |

---

## 2. Ocena konfiguracji strony (0–100, im wyżej, tym lepiej)

Liczymy ją od 100 w dół: każdy znaleziony problem odejmuje punkty zależnie od swojej wagi.

```
ocena = max(0, 100 − 15 · (problemy wysokie) − 8 · (problemy średnie) − 3 · (problemy niskie))
```

| Obszar | Reguła | Waga |
|---|---|---|
| Szyfrowanie | strona bez HTTPS | wysoka |
| | brak nagłówka `Strict-Transport-Security` | średnia |
| | HSTS krótszy niż 180 dni | niska |
| Nagłówki | brak `Content-Security-Policy` | średnia |
| | CSP pozwala na `'unsafe-inline'` w skryptach | niska |
| | brak ochrony przed clickjackingiem (`X-Frame-Options` lub `frame-ancestors`) | średnia |
| | brak `X-Content-Type-Options: nosniff` | niska |
| | brak `Referrer-Policy` | niska |
| Ujawnianie informacji | wersja oprogramowania w `Server`, `X-Powered-By` i podobnych | niska (za każdy nagłówek) |
| Ciasteczka | brak `Secure`, `HttpOnly` lub `SameSite` | średnia dla ciasteczek sesyjnych, niska dla pozostałych |
| Formularze | hasło wysyłane przez HTTP | wysoka |
| | formularz na stronie HTTPS wysyła dane przez HTTP | średnia |
| | formularz z hasłem używa metody GET | średnia |
| Treść | mieszana treść (zasoby przez HTTP na stronie HTTPS) | średnia |
| | zewnętrzne skrypty bez atrybutu `integrity` (SRI) | niska |

Oprócz tego narzędzie rozpoznaje technologie i ich wersje (jQuery, Bootstrap, WordPress, nginx, Apache, PHP i inne) po nazwach plików, znaczniku `meta generator` i nagłówkach. Każdą zamienia na nazwę produktu CPE i szuka jej podatności w NVD oraz w lokalnej bazie Neo4j (tylko odczyt).

**Ograniczenie:** ocena konfiguracji mówi o **słabych punktach**, a nie o potwierdzonej podatności. Brak CSP nie oznacza, że na stronie jest XSS, tylko że strona nie ma dodatkowej warstwy ochrony.

---

## 3. Reputacja zagrożenia (0–100, im wyżej, tym gorzej)

Reputacja mówi, **na ile domena jest podejrzana** według publicznych baz. Liczy ją ta sama funkcja `ocen()` z [ioc_reputation.py](../src/risk/ioc_reputation.py), która ocenia wszystkie IoC w projekcie. Domena sprawdzana na żywo dostaje więc wynik porównywalny z tymi w Wyszukiwarce.

### 3.1. Dane wejściowe

Każde zgłoszenie domeny w ThreatFox lub w raporcie OTX to jeden wiersz z tymi cechami:

| Cecha | ThreatFox | OTX |
|---|---|---|
| pewność | `confidence_level / 100` | stała **0,7** (OTX jej nie podaje) |
| powiązanie z grupą APT | – | raport ma pole `adversary` |
| powiązanie z malware | znana rodzina (nie „Unknown”) | raport ma `malware_families` |
| data | `last_seen` lub `first_seen` | `modified` lub `created` |

Wszystkie zgłoszenia domeny łączymy w jeden wiersz:
- `n_zgloszen`: liczba różnych zgłoszeń,
- `n_zrodel`: liczba różnych baz (1 lub 2),
- `pewnosc`: najwyższa pewność,
- `aktor` i `malware`: czy którekolwiek zgłoszenie ma takie powiązanie,
- `ostatnio`: data najnowszego zgłoszenia.

### 3.2. Wzór

**Krok 1. Rdzeń: jak poważne jest zgłoszenie.**

```
s_powiazania = 1,0 jeśli grupa APT,  0,7 jeśli znane malware,  0 w przeciwnym razie
rdzeń        = 0,5 · pewność + 0,5 · s_powiazania
```

**Krok 2. Wzmocnienie: jak dobrze zgłoszenie jest potwierdzone.**

```
s_czestosc   = min(1, ln(1 + n_zgloszen) / ln(11))     → maksimum przy 10 zgłoszeniach
s_zrodla     = 1 jeśli zgłosiły ją oba źródła, inaczej 0
wzmocnienie  = 1 + 0,4 · s_czestosc + 0,3 · s_zrodla   → od 1,0 do 1,7
```

Logarytm sprawia, że pierwsze zgłoszenia ważą najwięcej, a kolejne coraz mniej.

**Krok 3. Normalizacja.**

```
wynik = min(1, rdzeń · wzmocnienie / 1,3)
```

Dzielnik 1,3 zapobiega temu, żeby każde pewne zgłoszenie od razu dostawało maksimum.

**Krok 4. Świeżość: IoC szybko się starzeją.**

```
świeżość = 0,5 + 0,5 · 0,5^(dni_od_ostatniego_zgłoszenia / 14)
```

Świeżość spada o połowę zakresu co 14 dni, ale nigdy poniżej 0,5, bo stare zgłoszenie dalej coś znaczy. Gdy data jest nieznana, przyjmujemy 60 dni.

**Krok 5. Kara za popularną domenę.**

```
kara = 0,2 jeśli domena jest w pierwszych 100 000 listy Tranco, inaczej 1
```

Popularne strony (np. booking.com) pojawiają się w raportach głównie jako marka, pod którą ktoś się podszywa. Kara dotyczy tylko samej domeny i jej strony głównej. Nie obejmuje subdomen na darmowych hostingach (`zly.mooo.com`) ani konkretnych plików (`github.com/.../malware.zip`).

**Krok 6. Wynik i poziom.**

```
reputacja = 100 · wynik · świeżość · kara
```

| Reputacja | Poziom |
|---|---|
| 0 – 29,9 | 🟢 niskie |
| 30 – 59,9 | 🟡 średnie |
| 60 – 79,9 | 🟠 wysokie |
| 80 – 100 | 🔴 krytyczne |

Gdy domeny nie ma w żadnej bazie, reputacja nie jest liczona („brak zgłoszeń”). **Nie oznacza to, że strona jest bezpieczna**, tylko że nikt jej nie zgłosił.

### 3.3. Przykład

Domena zgłoszona 3 razy w ThreatFox z pewnością 100%, powiązana ze znanym malware, ostatnio 2 dni temu, nieobecna w OTX:

| Krok | Obliczenie | Wartość |
|---|---|---|
| rdzeń | 0,5 · 1,0 + 0,5 · 0,7 | 0,850 |
| s_czestosc | ln(4) / ln(11) | 0,578 |
| wzmocnienie | 1 + 0,4 · 0,578 + 0,3 · 0 | 1,231 |
| wynik | min(1, 0,850 · 1,231 / 1,3) | 0,805 |
| świeżość | 0,5 + 0,5 · 0,5^(2/14) | 0,953 |
| **reputacja** | 100 · 0,805 · 0,953 · 1 | **76,7 → 🟠 wysokie** |

Gdyby to była domena z listy Tranco: 76,7 · 0,2 = **15,3 → 🟢 niskie**.

### 3.4. Informacje dodatkowe (poza wzorem)

Te sygnały pokazujemy obok wyniku, ale nie zmieniają one liczby:

- **URLhaus:** ile adresów z domeny rozsyłało malware i ile z nich nadal działa,
- **czarne listy** Spamhaus DBL i SURBL (z odpowiedzi URLhaus),
- **zaufanie OTX:** czy OTX sam oznacza domenę jako znaną, legalną (np. „Akamai Popular Domain”).

Nie włączamy ich do wzoru, żeby reputacja liczona na żywo była zgodna z oceną IoC w bazie, która korzysta tylko z ThreatFox i OTX.

---

## 4. Weryfikacja

- Testy jednostkowe: `pytest tests` (41 testów, w tym 15 dla tego modułu).
- Refaktoryzacja wzoru reputacji (wydzielenie `ocen()`) daje wyniki identyczne ze starszą wersją dla wszystkich 18 914 IoC (różnica 0,0).
- Sprawdzenie na żywo:
  - example.com: ocena konfiguracji 70; 50 wzmianek w OTX, ale domena popularna i oznaczona przez OTX jako zaufana, więc reputacja 18,3 (🟢 niskie),
  - domena z ThreatFox powiązana z malware: reputacja 63,8 (🟠 wysokie).
