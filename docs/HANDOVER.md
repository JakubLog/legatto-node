# Przekazanie systemu biuru

Dokument dla posła i admina biura. Opisuje, co biuro dostaje, jak przechowywać pakiet odzyskiwania i co można zrobić samodzielnie w panelu biura. Model zaufania: `docs/SECURITY.md`. Dodawanie osób i urządzeń krok po kroku: `docs/ONBOARDING-DEVICE.md`.

## 1. Co biuro dostaje

| Element | Gdzie | Kto ma dostęp |
|---|---|---|
| Serwer (VPS) z CRM Legatto | projekt Hetzner Cloud biura — biuro jest właścicielem (Owner) | biuro; dostawca tylko w oknie dostępu serwisowego otwartym przez biuro |
| Prywatna sieć biura (tailnet, WireGuard) | serwer działa jako koordynator pod `vpn.<domena>` | urządzenia dodane przez biuro w panelu (Osoby) |
| CRM | `https://app.<domena>` — tylko z urządzeń w sieci biura | osoby z kontem w CRM; konta zakłada panel biura (Osoby) |
| Panel biura | `https://admin.app.<domena>/console/` — tylko z **urządzeń biura** (urządzeń administratorów) | administratorzy biura z kontem w panelu (hasło + kod TOTP) |
| Strona startowa urządzenia biura | `https://admin.app.<domena>/` — tylko z **urządzeń biura**; odnośniki do CRM, CRM w trybie administratora (`/biuro`, stały baner „Tryb administratora”: zespół, reset 2FA, eksport danych, linki logowania), panelu biura i strony posła | bez logowania (same odnośniki) |
| Strona posła i formularz kontaktowy | `https://<domena>` — Cloudflare Pages i Worker na koncie Cloudflare biura | publicznie; treść formularza szyfruje przeglądarka wyborcy kluczem biura |
| Pakiet odzyskiwania | plik `.age` + karta do wydruku + hasło | tylko biuro |
| Backup | wbudowany backup Hetzner w projekcie biura + ręczny eksport posła | biuro |

Dostawca po instalacji nie ma: członkostwa w koncie Cloudflare biura, roli w projekcie Hetzner, dostępu SSH ani dostępu do panelu poza oknem, które otworzy biuro. Dostawca widzi tylko status techniczny serwera w swoim monitoringu (bez danych osobowych): wersję, wynik weryfikacji podpisu, dysk, wiek kopii, liczniki.

## 2. Pakiet odzyskiwania

### 2.1 Co zawiera

Pakiet powstaje na serwerze i nie przechodzi przez dostawcę. Zawiera:

- konto awaryjne panelu `awaryjny` (hasło i seed TOTP; każde wygenerowanie nowego pakietu je zmienia i unieważnia poprzednie);
- hasło konta `recovery`, które działa wyłącznie na konsoli VPS w Hetzner (`sudo` z hasłem);
- klucz prywatny formularza (seed X-Wing, credential `legatto-form-key`) — bez niego nie da się odczytać zgłoszeń z kolejki;
- klucz główny Vault (pgsodium) i klucz pól danych osobowych;
- kontakty z sekcji „Kogo powiadomić” (karta).

Pakiet jest zaszyfrowany (`age`, hasło z 10 słów). Karta do wydruku zawiera szyfrogram jako kody QR i ponumerowane linie tekstu z sumą kontrolną — **bez hasła**.

### 2.2 Jak wygenerować (jednorazowo)

Pakiet jest obowiązkowym krokiem pierwszej konfiguracji (krok 4 z 7, §3.1); nie da się go pominąć. Dopóki pakiet nie jest zapisany i potwierdzony, każda strona panelu pokazuje czerwony pasek „Pakiet odzyskiwania nie jest zapisany” z odnośnikiem „Zapisz pakiet teraz”, a pulpit — sprawę „Zapisz pakiet odzyskiwania”. Później stan pakietu widać w Panel → Kopia i odzyskiwanie → „Pakiet odzyskiwania”.

Proces jest prowadzony krok po kroku i **jednorazowy**:

0. Informacja: proces jest jednorazowy; pakiet i hasło przechowuj w absolutnie bezpiecznym miejscu; ich wyciek to bezpośrednie zagrożenie dla danych osobowych; utratę albo podejrzenie wycieku zgłaszasz dostawcy natychmiast. Potwierdzasz, że rozumiesz.
1. Kod TOTP — serwer przygotowuje pakiet.
2. Hasło (10 słów) jest zasłonięte: „Pokaż” je odsłania, „Kopiuj” kopiuje. Archiwum ZIP z pakietem i kartą do wydruku pobiera się samo; gdy pobieranie nie ruszy, jest przycisk „Pobierz pakiet (ZIP)”. Hasła nie ma w ZIP-ie — zapisz je na papierze.
3. Pytanie kontrolne: czy hasło i pliki są już bezpiecznie zapisane. Potwierdzenie (kod TOTP) od razu usuwa pliki i hasło z serwera. Bez potwierdzenia znikają po 10 minutach, a proces można powtórzyć.
4. Koniec: strona pokazuje, kto i kiedy zapisał pakiet. Ponowne uruchomienie procesu z panelu nie jest możliwe.

Nowy pakiet (po utracie, wycieku albo po użyciu konta awaryjnego) odblokowuje tylko dostawca w oknie serwisowym (`legatto-console-exec recovery-reset`); nowy pakiet unieważnia konto awaryjne poprzedniego.

### 2.3 Jak przechowywać

- Plik pakietu na **dwóch nośnikach** (np. dwa pendrive'y), w dwóch różnych miejscach.
- Karta wydrukowana i przechowywana razem z jednym z nośników (np. w sejfie biura).
- **Hasło osobno**, u innej osoby niż nośniki (np. u posła albo w sejfie bankowym).
- Nie wysyłaj hasła e-mailem ani SMS-em. Nie trzymaj hasła w tym samym menedżerze haseł co nośniki.
- Po wygenerowaniu nowego pakietu (po resecie przez dostawcę) zniszcz stare nośniki i karty: stare konto awaryjne już nie działa, ale klucze danych w starym pakiecie nadal są aktualne, dopóki ich nie zmieniono.

Odszyfrowanie poza serwerem: pakiet to plik `age` z hasłem (`age -d -o pakiet.tar.gz <plik>.age`, program pyta o hasło). Sprawdzenie, czy klucze w pakiecie są aktualne, wykonuje na serwerze `legatto-recovery-pack verify` (root, w oknie serwisowym albo z konsoli VPS kontem `recovery`).

### 2.4 Kiedy go użyć

- Utrata wszystkich kont panelu (np. wszyscy administratorzy zgubili telefony z kodem TOTP): zaloguj się do panelu kontem `awaryjny` z urządzenia biura. Konta awaryjnego nie ma na liście Osoby — to nie jest osoba.
- Utrata wszystkich urządzeń biura: konsola VPS w Hetzner → konto `recovery` → rejestracja nowego urządzenia (§2.5).
- Utrata serwera i backupu: klucz formularza jest jedyną drogą do odczytania zgłoszeń, które czekają w kolejce Cloudflare (retencja 14 dni). Repo nie ma dziś narzędzia do importu tego klucza ani do odczytu kolejki poza serwerem biura — odzyskanie zgłoszeń wymaga pracy dostawcy.

### 2.5 Dostęp awaryjny z konsoli VPS

Gdy w tailnecie nie zostało żadne urządzenie biura albo panel nie działa:

1. Zaloguj się w Hetzner Console (biuro jest Ownerem projektu) → serwer → **Console**, użytkownik `recovery`, hasło z pakietu odzyskiwania.
2. Rejestracja nowego urządzenia biura:
   ```sh
   sudo legatto-tailnet enroll --kind office-device --actor '{"kind":"office-admin","id":"recovery"}' --json
   ```
   Wynik zawiera `login_server` i jednorazowy `key` (ważny 30 min). Dalej jak w `docs/ONBOARDING-DEVICE.md` §4.3 (komputer z kluczem, polecenie `tailscale up`). Tak dodane urządzenie nie ma właściciela: po odzyskaniu dostępu przypisz je w Panel → Osoby → „Wszystkie urządzenia” → „Przypisz”.
3. Okno serwisowe dla dostawcy, gdy panel nie działa:
   ```sh
   sudo legatto-breakglass enable --hours 4 --reason "awaria panelu, prośba biura" --actor '{"kind":"office-admin","id":"recovery"}'
   ```
4. Po odzyskaniu dostępu poproś dostawcę o reset pakietu i przygotuj w panelu nowy (Kopia i odzyskiwanie → Pakiet odzyskiwania); poprzednie konto awaryjne traci ważność.

## 3. Panel biura

Adres: `https://admin.app.<domena>/console/`. Otwiera się tylko z urządzenia biura w sieci biura, czyli z urządzenia administratora (urządzenie pracownika ma dostęp tylko do CRM). Działa też na telefonie (menu pod przyciskiem w lewym górnym rogu). Logowanie: login, hasło, kod TOTP. Jak w banku: po **5 minutach bez aktywności** panel sam wylogowuje i wraca do logowania (minutę wcześniej pokazuje ostrzeżenie z przyciskiem „Zostań zalogowany”); najpóźniej po 8 h. Pięć błędnych kodów TOTP w 15 min blokuje konto. Przycisk „Otwórz CRM biura” prowadzi do CRM, a w CRM administrator ma w menu „Panel administratora biura”.

Każda akcja zmieniająca stan wymaga świeżego kodu TOTP i trafia do dziennika audytu z nazwą urządzenia, z którego ją wykonano. Klucze, linki, hasła startowe i kody, które panel pokazuje po akcji, widać tylko raz: po 10 minutach znikają z serwera i nie da się ich odtworzyć.

Menu:

| Grupa | Strona | Co można zrobić |
|---|---|---|
| Biuro | Pulpit | „Do zrobienia”: najwyżej 4 sprawy naraz, w stałej kolejności (blokada, pakiet odzyskiwania, kontakty, urządzenia czekające na zatwierdzenie, osoby bez hasła do CRM, drugi administrator, wysyłka e-maili (Resend), aktualizacja czekająca na decyzję, otwarty dostęp serwisowy); kafle stanu (Serwer, Kopia danych, Dostęp serwisowy, Osoby); skróty „Dodaj osobę”, „Zgubiony telefon? Ktoś odchodzi?”, „Podejrzenie ataku?”; w „Szczegółach technicznych serwera” stan aktualizacji, dostępu serwisowego, kopii bazy, testu odtworzenia, formularza, publikacji strony, certyfikatu, ruchu wychodzącego, dziennika audytu i trybu bezpieczeństwa |
| Biuro | Osoby | lista osób z rolą, urządzeniami i stanem; zakładki „Wszystkie urządzenia” i „Byłe osoby”; „Dodaj osobę” z kartą do przekazania, szczegóły osoby, zatwierdzanie iPhone'a i komputera, „Odbierz dostęp” (§3.2) |
| Ochrona | Bezpieczeństwo | blokada tymczasowa i czarna skrzynka (§4.1), „Kogo powiadomić” (§7), „Dziennik zmian” |
| Ochrona | Kopia i odzyskiwanie | pakiet odzyskiwania (§2), kopia nocna i test odtworzenia (§6.1), pełny eksport serwera (§6.3) i odnośnik do eksportu czytelnego w CRM (§6.2) |
| Serwer | Aktualizacje | zainstalowana wersja i kanał; oczekujące wydania z opisem zmian, poprawkami bezpieczeństwa i poszerzeniami ruchu wychodzącego; zatwierdzenie (w oknie nocnym, opcjonalnie „nie wcześniej niż”, albo „Zatwierdź i zainstaluj teraz”), odrzucenie, wycofanie, włączenie i wyłączenie automatycznych poprawek bezpieczeństwa (§5) |
| Serwer | Funkcje | włączanie i wyłączanie funkcji z ruchem zewnętrznym (§8) |
| Serwer | Dostęp serwisowy | otwarcie i zamknięcie okna dla dostawcy; podsumowania okien (logowania SSH, polecenia sudo, uruchomienia Ansible, spójność dziennika) (§4) |
| stopka menu | — | „Otwórz CRM biura”, „Moje konto (hasło, kod)” (§3.4), „Wyloguj” |

### 3.1 Pierwsza konfiguracja i konto Posła

Pierwsze konto panelu zakłada biuro przy instalacji kodem jednorazowym od dostawcy (`/console/konfiguracja`, ważny 24 h, tylko z urządzenia biura). Hasło wybiera samo, kod TOTP skanuje do swojej aplikacji. Po pierwszym logowaniu panel prowadzi przez **pierwszą konfigurację**. Do jej zakończenia pozostałe strony są niedostępne, poza „Atak? Blokada”. Kroki:

1. **Start** — do czego służy panel i zasady bezpieczeństwa.
2. **Kontakty** — kto zgłasza naruszenia do UODO (§7). Wymagane.
3. **Konto Posła** — przycisk „Dodaj Posła” otwiera kreator „Dodaj osobę” (§3.2) z rolą Poseł. Wymagane.
4. **Pakiet odzyskiwania** — obowiązkowy, bez możliwości pominięcia (§2.2).
5. **Ustawienia** — przegląd ustawień domyślnych: co jest zawsze włączone (tunel, dziennik audytu, kopia co noc, zamknięty dostęp serwisowy, automatyczne wylogowanie), automatyczne poprawki bezpieczeństwa (włączone domyślnie, można wyłączyć) i funkcje z ruchem zewnętrznym.
6. **Zespół** — drugi administrator (zalecany) i pracownicy, przez ten sam kreator „Dodaj osobę”. Można to zrobić później.
7. **Gotowe** — podsumowanie. „Zakończ konfigurację” działa dopiero, gdy kontakty, konto Posła i pakiet odzyskiwania są gotowe.

Konto Posła:

- Panel pokazuje komunikat: „To robi się raz. Kolejnych Posłów nie dodaje się w panelu.” Sprawdź imię, nazwisko i adres e-mail przed utworzeniem. Po zakończeniu pierwszej konfiguracji panel odmówi założenia konta Posła.
- Poseł dostaje konto w CRM z pełnymi uprawnieniami (login = adres e-mail) i urządzenie w sieci biura. Opcja „Poseł sam będzie zarządzał tym panelem” daje mu też konto w panelu, a jego urządzeniu — dostęp do panelu.
- Panel nie ustala hasła. Karta do przekazania (§3.2) ma kod C: **jednorazowy link** do ustawienia hasła, ważny 24 godziny. Poseł otwiera go na urządzeniu w sieci biura, ustawia własne hasło, a CRM od razu wymaga włączenia uwierzytelniania dwuskładnikowego (aplikacja TOTP). Kolejne logowania: `https://app.<domena>`.
- Przekaż kartę osobiście, nie e-mailem ani komunikatorem: kto ma link, ustawi hasło do konta.
- Zgubiony albo wygasły link: Osoby → Poseł → „Nowy link do CRM” (poprzedni przestaje działać).
- Jeśli CRM ma już konto Posła założone wcześniej (przed wersją 0.3.0), krok to pokazuje; połącz je z osobą w Osoby → „Do połączenia” (§3.2).
- Panel nie zmienia roli Posła i nie odbiera mu dostępu. Zgubione urządzenie Posła odłączysz jak każde inne, ale konto Posła blokuje tylko dostawca na wniosek biura.

Dlaczego link, a nie hasło: ani panel, ani dostawca nie znają hasła Posła, a nowy serwer nie potrzebuje do tego poczty e-mail (link jest na karcie).

### 3.2 Osoby

Strona „Osoby” to jedno miejsce na ludzi biura: kto ma dostęp do CRM i panelu i na jakich urządzeniach. Rola osoby decyduje o wszystkim naraz:

| Rola | CRM | Panel biura | Urządzenie w sieci biura |
|---|---|---|---|
| Poseł | pełne uprawnienia | tylko jeśli tak wybrano w pierwszej konfiguracji | z dostępem do panelu, jeśli Poseł ma konto w panelu; inaczej tylko do CRM |
| Administrator biura | administrator (pełne uprawnienia) | tak | urządzenie biura: CRM i panel |
| Pracownik | pracownik: sprawy, wyborcy, kalendarz, korespondencja | nie | urządzenie pracownika: tylko CRM |
| Asystent („Tylko przegląda dane”) | asystent: tylko odczyt | nie | urządzenie pracownika: tylko CRM |

Zalecamy **dwóch administratorów**: gdy jeden zgubi telefon, drugi przywróci mu dostęp.

**Dodaj osobę** (Osoby → „Dodaj osobę” albo skrót na pulpicie) — kreator w 5 krokach:

1. **Kto to jest** — imię i nazwisko oraz adres e-mail (to login do CRM; bez zgody administratora panel nic na niego nie wysyła). Login w panelu i w sieci biura tworzy się sam z imienia i nazwiska (w „Szczegółach” można go poprawić; później nie da się go zmienić).
2. **Rola** — „Pracownik” (z opcją „Tylko przegląda dane (asystent)”) albo „Administrator biura”.
3. **Urządzenie** — „Telefon z Androidem” (osoba zeskanuje kody z karty, może to zrobić sama), „iPhone” albo „Komputer” (zatwierdzasz je kodem z urządzenia, gdy osoba jest obok), albo „Dodam później”. Dla Androida wybierasz ważność klucza: „Osoba jest obok mnie” — 30 minut, albo „Wydrukuję kartę i przekażę później” — 24 godziny.
4. **Sprawdź i utwórz** — podsumowanie i kod TOTP → „Utwórz dostęp”. Jedno żądanie tworzy konto w CRM, dostęp urządzenia i (dla administratora) konto w panelu. Gdy jeden element się nie uda, panel cofa pozostałe i pokazuje, co poszło źle. Gdy biuro ma wysyłkę e-maili (§3.3), jest tu opcja „Wyślij link do CRM także e-mailem”.
5. **Karta** — karta do przekazania, pokazana tylko raz.

**Karta do przekazania** („Twój dostęp do systemów biura”, wydruk A4, przycisk „Drukuj kartę”) prowadzi osobę krok po kroku. Kody QR na karcie:

- **A** — adres serwera sieci biura (`https://vpn.<domena>`);
- **B** — jednorazowy klucz telefonu z Androidem (30 minut albo 24 godziny). Dla iPhone'a i komputera zamiast klucza karta ma instrukcję zatwierdzenia kodem;
- **C** — jednorazowy link do ustawienia hasła w CRM (24 godziny);
- **D** — adres panelu biura (tylko administrator);
- **E** — kod do aplikacji uwierzytelniającej panelu (tylko administrator). **Nie drukuje się**: osoba skanuje go z ekranu przy administratorze.

Hasło startowe do panelu też jest tylko na ekranie; na wydruku jest „pokazane przy administratorze”. Przy pierwszym logowaniu panel każe ustawić własne hasło. Kartę przekaż osobiście, nie e-mailem ani komunikatorem; po użyciu osoba ją niszczy. Kartę z kluczem ważnym 24 godziny trzymaj jak klucz do biura. Po zamknięciu strony albo po 10 minutach kodów z karty nie da się odtworzyć: wtedy w szczegółach osoby użyj „Nowy link do CRM” albo „Dodaj urządzenie”. Gdy osoba zrobi wszystkie kroki, na liście Osoby ma stan „Działa”.

**Szczegóły osoby** (Osoby → „Otwórz”):

- **Dostęp.** CRM: stan konta (czeka na hasło, aktywne, zablokowane) i „Nowy link do CRM” (§3.3); gdy osoba nie ma konta — „Załóż konto w CRM”. Panel biura: „Nowe hasło startowe” (obecne hasło przestaje działać, kod z aplikacji zostaje) i „Nowy kod do aplikacji” (stary kod przestaje działać od razu, nowy skanuje się z ekranu przy tej osobie). Rola: „Zmień rolę”. Zmiana na administratora daje osobie konto w panelu, a jej urządzeniom dostęp do panelu. Zmiana z administratora na pracownika usuwa konto w panelu i odłącza urządzenia biura — osoba dodaje je ponownie jako swoje urządzenia. Własnej roli i roli Posła nie zmienisz.
- **Urządzenia.** Lista urządzeń z „Odłącz”, urządzenia czekające na zatwierdzenie („Zatwierdź”) i jeszcze niewykorzystane klucze. „Dodaj urządzenie”: telefon z Androidem (nowy klucz, 30 minut albo 24 godziny), iPhone albo komputer (zatwierdzanie kodem). Przy trzech i więcej urządzeniach panel przypomina, że każde to kolejny sprzęt do zabezpieczenia.
- **Historia.** Ostatnie działania dotyczące osoby; pełny dziennik: Bezpieczeństwo → „Dziennik zmian”.

**Zatwierdzanie iPhone'a i komputera.** Osoba instaluje Tailscale i łączy się z serwerem biura: na iPhonie wybiera własny serwer („Use a custom coordination server”, adres z kodu A) i stuka „Log in”; na komputerze wpisuje `tailscale up --login-server=https://vpn.<domena>`. Urządzenie pokazuje stronę z kodem rejestracji (`hskey-authreq-…`). Administrator otwiera Osoby → osoba → „Dodaj urządzenie” → „iPhone” albo „Komputer” (albo sprawę „Zatwierdź telefon: …” na pulpicie), przepisuje kod albo wkleja adres strony z urządzenia, podaje kod TOTP i zatwierdza. **Zatwierdzaj tylko urządzenie, które widzisz** — kod od kogoś obcego dałby mu dostęp do CRM. Kod jest ważny ok. 15 minut; potem osoba stuka „Log in” jeszcze raz. Szczegóły dla osoby: `docs/ONBOARDING-DEVICE.md`.

**Odbierz dostęp** (szczegóły osoby → „Odbierz dostęp”, kod TOTP). Panel pyta „Co się stało?”:

| Wybór | Co robi panel |
|---|---|
| Zgubione albo skradzione urządzenie | odłącza zaznaczone urządzenia od sieci biura; od razu tracą dostęp do CRM i panelu. Konto w CRM i panelu zostaje |
| Osoba kończy pracę w biurze | odłącza wszystkie urządzenia osoby i unieważnia nieużyte klucze; blokuje konto w CRM i wylogowuje je wszędzie (sprawy, notatki i historia z nazwiskiem osoby zostają); usuwa konto w panelu. Osoba trafia do zakładki „Byłe osoby” |
| Przerwa (urlop, choroba) | blokuje logowanie do CRM (z wylogowaniem wszędzie) i do panelu; urządzenia zostają. W szczegółach osoby „Zakończ przerwę” odblokowuje logowanie. W czasie przerwy panel nie wyda nowego linku ani klucza i nie zatwierdzi urządzenia |

Wynik panel pokazuje osobno dla każdego systemu (urządzenia, CRM, panel). Gdy coś się nie uda, jest przycisk „Spróbuj ponownie”, a w „Byłe osoby” — „Dokończ odbieranie”. Nie możesz odebrać dostępu sobie ani ostatniemu administratorowi biura (najpierw dodaj drugiego). Konto Posła blokuje tylko dostawca na wniosek biura. Zgubione urządzenie możesz odłączyć każdemu. Gdy osoba odchodzi, zmień też wspólne hasła, które znała (np. Wi-Fi biura), i odbierz klucze do biura.

**Zakładki listy:**

- **Wszystkie urządzenia** — każde urządzenie w sieci biura z właścicielem, dostępem (CRM albo CRM i panel) i ostatnią aktywnością; „Odłącz” przy każdym. Urządzenie bez właściciela ma „Przypisz”. Serwera nie ma na liście; urządzenia dostawcy są oznaczone „dostawca”.
- **Byłe osoby** — kto i kiedy odebrał dostęp. „Dodaj ponownie” zakłada dostęp od nowa (osoba dostaje nową kartę).
- **Do połączenia (sprzed wersji 0.3.0)** — pod listą osób. Loginy personelu, konta panelu i konta CRM założone przed wersją 0.3.0, poza listą osób. „Połącz z osobą”: imię i nazwisko i konto w CRM (rola osoby = rola tego konta). Dostęp się przy tym nie zmienia; panel zaczyna tylko pokazywać urządzenia i konta tej osoby razem.

Pierwsze konto panelu (założone kodem od dostawcy) jest na liście od razu jako Administrator biura, razem z urządzeniem biura, z którego je założono — nie trzeba go łączyć. Konta w CRM ta osoba jeszcze nie ma: w jej szczegółach jest „Załóż konto w CRM”.

### 3.3 Konta CRM i wysyłka e-maili (Resend)

W instalacji biurowej konta CRM zakłada wyłącznie panel biura (Osoby), dla wszystkich ról. CRM w zarządzaniu zespołem odsyła do panelu: „Konta zakłada się w panelu biura → Osoby”.

Panel nie potrzebuje poczty e-mail: hasło osoba ustawia sama przez jednorazowy link (karta, kod C). „Nowy link do CRM” w szczegółach osoby tworzy nowy link (24 godziny, działa raz) i unieważnia poprzedni. Działa też, gdy osoba ma już hasło: po zapomnieniu hasła ustawi przez niego nowe. Gdy biuro ma skonfigurowaną wysyłkę e-maili (Resend: klucz i nadawca), na stronie logowania CRM jest „Nie pamiętam hasła”: osoba wpisuje adres e-mail i dostaje link do ustawienia nowego hasła. Bez wysyłki e-maili CRM pokazuje „Nie pamiętasz hasła? Poproś administratora biura o nowy link do CRM (panel biura → Osoby).” — wtedy zapomniane hasło to: administrator → Osoby → osoba → „Nowy link do CRM”. Link nie resetuje uwierzytelniania dwuskładnikowego. Zgubiony telefon z aplikacją z kodem do CRM: Osoby → osoba → „Zgubiony telefon: wyłącz 2FA w CRM i daj nowy link” (kod TOTP; także dla Posła) — CRM usuwa kod 2FA i wylogowuje osobę wszędzie, a panel pokazuje raz nowy link, przez który osoba ustawi hasło i zeskanuje nowy kod.

Wysyłkę e-maili biuro konfiguruje w CRM: Integracje → Powiadomienia (klucz Resend). Gdy jest skonfigurowana, kreator „Dodaj osobę” (krok „Sprawdź i utwórz”) i „Nowy link do CRM” mają dodatkowo opcję „Wyślij link także e-mailem”. Bez Resend link przekazuje się osobiście, a pulpit pokazuje sprawę „Skonfiguruj wysyłkę e-maili (Resend)”.

### 3.4 Moje konto

Stopka menu → „Moje konto (hasło, kod)”:

- **Hasło do panelu** — zmiana (co najmniej 12 znaków). Jeśli hasło startowe ustawił inny administrator, panel wymusza zmianę przy pierwszym logowaniu. Wymyśl inne hasło niż do CRM.
- **Kod z aplikacji uwierzytelniającej** — „Nowy kod do aplikacji”, gdy zmieniasz telefon albo aplikację. Potwierdzasz go jeszcze starym kodem; stary przestaje działać od razu, nowy skanujesz na następnym ekranie.

Zgubiony telefon z kodem do panelu: inny administrator otwiera Osoby → Twoja osoba → „Nowy kod do aplikacji” (i „Nowe hasło startowe”, jeśli hasło mogło wyciec). Gdy nie ma innego administratora — konto awaryjne z pakietu odzyskiwania (§2.4).

## 4. Dostęp serwisowy (break-glass)

Domyślnie dostawca **nie ma** dostępu do serwera. Gdy potrzebna jest praca serwisowa (aktualizacja konfiguracji, awaria, test odtworzenia):

1. Dostawca prosi o okno i podaje powód.
2. Panel → Dostęp serwisowy → wybierz czas (1–8 h), wpisz powód (10–500 znaków; będzie widoczny w dzienniku) → „Otwórz dostęp serwisowy" + kod TOTP.
3. Okno zamyka się samo po czasie. Możesz je zamknąć wcześniej: „Zamknij dostęp teraz" — zamknięcie zrywa trwające sesje.
4. Po zamknięciu w tabeli „Okna dostępu i podsumowania" sprawdź: kto się logował, jakie polecenia wykonał, czy uruchamiano Ansible i czy dziennik jest spójny.

W oknie dostawca ma pełne uprawnienia administratora serwera. Ochroną jest wtedy Twoja zgoda, limit czasu i zapis wszystkiego, co zrobi.

Gdy panel nie działa, okno można otworzyć z konsoli VPS kontem `recovery` (§2.5).

### 4.1 Blokada tymczasowa i czarna skrzynka

- **Blokada tymczasowa** (Panel → Bezpieczeństwo, kod TOTP, powód 10–500 znaków): CRM natychmiast przestaje działać dla wszystkich — pracowników i urządzeń biura — wszyscy zostają wylogowani, a otwarte okno serwisowe się zamyka. Panel biura działa dalej z urządzeń biura; tam blokadę zdejmujesz. Dane nie są szyfrowane, usługi działają. Gdy trzeba, możesz w trakcie blokady świadomie otworzyć dostawcy okno serwisowe. Użyj, gdy np. podejrzewasz przejęcie konta albo atak na kilka urządzeń naraz. Pojedyncze zgubione urządzenie wystarczy odłączyć (§3.2, „Odbierz dostęp”).
- **Czarna skrzynka** (kod TOTP i wpisanie identyfikatora biura jako potwierdzenie): na wypadek poważnego incydentu. Serwer odcina dostęp całego biura (także panelu), zatrzymuje CRM i szyfruje bazę, pliki, lokalne kopie bazy i klucze danych do klucza dostawcy, a jawne kopie usuwa. **Biuro nie może jej zdjąć samo** — odszyfrowuje tylko dostawca (logując się po SSH). Monitoring dostawcy dostaje sygnał od razu. Kopie Hetzner sprzed włączenia zostają; o nich decyduje Owner projektu Hetzner po incydencie. W trybie czarnej skrzynki eksport i aktualizacje są niedostępne.
- Obie akcje są zapisane w dzienniku audytu (kto, kiedy, powód).

## 5. Aktualizacje

- **Poprawki bezpieczeństwa** (`security`) instalują się same w nocnym oknie instalacji, po przejściu przez serwer testowy dostawcy i minimalnych opóźnieniach (biura pilotażowe ≥ 2 h, pozostałe ≥ 4 h od zobaczenia wydania). Możesz wyłączyć automat (Aktualizacje → „Wyłącz automatyczne poprawki"); dostawca widzi to w monitoringu, a każda poprawka będzie czekać na Twoją zgodę.
- **Zmiany funkcjonalne** (`feature`) **nigdy nie instalują się bez Twojej zgody.** Przed zatwierdzeniem przeczytaj „Opis zmian" i sprawdź stan „czeka na Twoją decyzję". Gdy wydanie czeka, pulpit pokazuje sprawę „Nowa wersja systemu czeka na Twoją decyzję”. Zatwierdzone wydanie instaluje się w najbliższym oknie instalacji (albo nie wcześniej niż wskazany czas). „Zatwierdź i zainstaluj teraz" pomija tylko nocne okno: instalacja rusza od razu, ale nie wcześniej niż po obowiązkowym opóźnieniu kanału („Najwcześniejsza instalacja"); na kilka minut CRM jest wtedy niedostępny — wybieraj to poza godzinami pracy biura albo po uprzedzeniu zespołu.
- **Poszerzenie ruchu wychodzącego.** Jeśli wydanie dodaje nowy adres zewnętrzny, panel pokazuje tabelę „Poszerzenie ruchu wychodzącego — wymaga Twojej zgody" (rola, host, port). Bez Twojej zgody nie zainstaluje się całe wydanie, także poprawka bezpieczeństwa.
- **Odrzucenie** — „Odrzuć wydanie" z powodem; dostawca zobaczy to w monitoringu.
- **Wycofanie** — Aktualizacje → „Wycofaj wydanie" przywraca poprzednie obrazy, konfigurację i programy; baza danych zostaje bez zmian. Nieudana instalacja wycofuje się sama.
- Stan „zablokowane — wymaga prac serwisowych" oznacza, że wydanie potrzebuje zmiany, którą wolno zrobić tylko w oknie dostępu serwisowego.

## 6. Backup i eksport danych

Stan kopii, test odtworzenia, pakiet odzyskiwania i eksport są w jednym miejscu: Panel → Kopia i odzyskiwanie.

### 6.1 Backup Hetzner (włącza biuro)

Jedyną kopią poza serwerem jest wbudowany backup Hetzner: 7 dziennych obrazów całego dysku w projekcie biura.

1. Konsola Hetzner → serwer → Backups → włącz (biuro jako Owner; dostawca nie ma tokenu ani roli w projekcie).
2. Przekaż dostawcy okno backupu, które pokazuje Hetzner (np. `22-02` UTC). Serwer wykonuje spójny zrzut bazy 60 min przed tym oknem, więc każdy obraz zawiera aktualną kopię bazy.
3. Bez włączonego backupu monitoring pokazuje brak kopii i alarm.

Co miesiąc serwer sam sprawdza, czy ostatni zrzut bazy daje się odtworzyć. Okresowo dostawca sprawdza, czy daje się odtworzyć obraz Hetzner: biuro otwiera okno serwisowe i tworzy **tymczasowy** token API Hetzner, który dostawca wpisuje w test na osobnym, odizolowanym klonie serwera; po teście klon jest usuwany, a biuro usuwa token. Datę ostatniej udanej kopii i ostatniego testu odtworzenia pokazuje Kopia i odzyskiwanie („Kopia nocna”, „Test odtworzenia”).

Świadomie przyjęte ograniczenia: kopie nie są szyfrowane kluczem biura (Hetzner ma do nich dostęp), są u tego samego dostawcy i na tym samym koncie co serwer, nie ma kopii tygodniowych ani miesięcznych. Szczegóły: `docs/SECURITY.md` §7.

### 6.2 Ręczny eksport danych posła

Niezależnie od backupu poseł może pobrać dane z CRM: strona eksportu danych w CRM, dostępna wyłącznie pod `https://admin.app.<domena>` (z urządzenia biura), dla posła z włączonym 2FA. Panel biura prowadzi do niej z Kopia i odzyskiwanie → „Eksport czytelny (ZIP)” → „Otwórz eksport w CRM”. Wynik to plik ZIP chroniony hasłem (AES-256), bez sekretów; każdy eksport zapisuje się w dzienniku audytu aplikacji. Zalecenie: eksport co miesiąc, przechowywany offline jak pakiet odzyskiwania.

### 6.3 Pełny eksport serwera (panel biura)

Panel → Kopia i odzyskiwanie → „Pełny eksport serwera" (kod TOTP). Serwer składa jedno zaszyfrowane archiwum z **całą bazą danych CRM** i **wszystkimi plikami z magazynu plików (Storage)**; trwa to od kilku minut do kilkudziesięciu, zależnie od ilości danych. Gdy archiwum jest gotowe, panel pokazuje **raz** hasło z dziesięciu słów i przycisk pobrania pliku `legatto-eksport-<biuro>-<data>.tar.age`. Plik i hasło są dostępne **przez 10 minut**, potem serwer usuwa je bezpowrotnie — pobierz plik i zapisz hasło od razu. Hasło nie trafia do logów ani do dziennika audytu; dziennik zapisuje tylko, kto i kiedy zlecił eksport, oraz sumę SHA-256 pliku. W trybie czarnej skrzynki eksport jest niedostępny.

Otwarcie archiwum (dowolny komputer z programem age, https://age-encryption.org):

```
age -d -o eksport.tar legatto-eksport-<biuro>-<data>.tar.age   # age zapyta o hasło (10 słów)
tar -xf eksport.tar
```

W środku: `README.txt` (ta sama instrukcja), `db/postgres.dump` (cała baza w formacie `pg_dump` custom — podgląd zawartości: `pg_restore -l db/postgres.dump`), `db/globals.sql` (role bazy), katalog `storage/` (pliki z CRM; nazwy i typy plików opisuje tabela `storage.objects` w bazie) i `manifest.json` (sumy SHA-256 wszystkich plików do sprawdzenia integralności). Pliki ze `storage/` można przeglądać od razu. Odtworzenie bazy na nowym serwerze wymaga tej samej wersji obrazu bazy i klucza Vault z pakietu odzyskiwania — wykonuje je dostawca razem z biurem.

Archiwum zawiera dane osobowe, także szczególnych kategorii (RODO art. 9): przechowuj je zaszyfrowane (nie rozpakowane) na nośniku pod kontrolą biura, hasło osobno, i nie wysyłaj ich pocztą.

## 7. Kogo powiadomić (kontakty incydentów)

Biuro jest **administratorem danych** i samo zgłasza naruszenia ochrony danych osobowych do UODO w ciągu 72 h (RODO art. 33). Dostawca zgłasza incydenty bezpieczeństwa produktu do CSIRT/ENISA (CRA art. 14) i powiadamia osoby wskazane przez biuro.

Panel → Bezpieczeństwo → „Kogo powiadomić”: osoba zgłaszająca do UODO (wymagana), zastępca, IOD (jeśli wyznaczony), uwagi. W pierwszej konfiguracji to krok „Kontakty”; dopóki kontaktów nie ma, pulpit pokazuje sprawę „Uzupełnij kontakty incydentów”. Dane trafiają do pakietu odzyskiwania; nie trafiają do monitoringu dostawcy. Pakiet zawiera kontakty z chwili jego przygotowania — późniejsza zmiana w panelu go nie aktualizuje (nowy pakiet odblokowuje tylko dostawca, §2.2).

## 8. Funkcje i co oznaczają dla danych

Panel → Funkcje. Włączenie funkcji jest zgodą biura na ruch wychodzący do wskazanej usługi (serwer od razu dopisuje jej adresy do listy dozwolonych połączeń). Przy asystencie AI i newsletterze zgoda dotyczy konkretnego dostawcy: zaznaczasz dostawców, a serwer otwiera ruch tylko do nich (funkcji nie da się włączyć bez zaznaczenia choćby jednego). CRM pokazuje w integracjach tylko dostawców z Twoją zgodą. Klucze API usług (Anthropic, Mistral AI, Resend, GetResponse) wpisuje administrator w ustawieniach CRM; aplikacja przechowuje je w Vault bazy.

| Funkcja | Domyślnie | Dokąd wychodzi ruch | Co to oznacza dla danych |
|---|---|---|---|
| Asystent AI (`ai`) | wyłączone | zaznaczeni dostawcy: Anthropic `api.anthropic.com`, Mistral AI `api.mistral.ai` | treść zapytań i przetwarzanych dokumentów trafia do dostawcy modelu: Anthropic — USA (transfer poza EOG), Mistral AI — UE (Francja); możliwe dane szczególnych kategorii (art. 9 RODO). Włączaj tylko po decyzji administratora danych i ocenie podstawy transferu |
| Serwer MCP (`mcp`) | wyłączone | brak nowych adresów; działa tylko w sieci biura | narzędzia AI na urządzeniach biura (Claude Code, Cursor, VS Code, Claude Desktop z rozszerzeniem `.mcpb`) czytają CRM; dane trafiają do dostawcy modelu, z którego korzysta to narzędzie. Wymaga włączonego asystenta AI. claude.ai w przeglądarce i w aplikacji mobilnej nie jest obsługiwane |
| Powiadomienia e-mail (`email`) | wyłączone | `api.resend.com` | treść powiadomień i adresy odbiorców przechodzą przez Resend (USA) |
| Newsletter (`newsletter`) | wyłączone | zaznaczeni dostawcy: GetResponse `api.getresponse.com`, Resend `api.resend.com` | lista odbiorców newslettera i treść wysyłek u wybranego dostawcy; Resend — USA (transfer poza EOG) |
| Powiadomienia push (`push`) | wyłączone | usługi push Google, Mozilla, Apple, Microsoft | treść powiadomienia przechodzi przez usługę producenta przeglądarki |
| Kalendarze ICS (`ics`) | wyłączone | tylko hosty wpisane przez biuro | serwer pobiera kalendarze z tych hostów; operator hosta widzi adres serwera |
| Sprawdzanie haseł HIBP (`hibp`) | **włączone** | `api.pwnedpasswords.com` | wysyłany jest tylko 5-znakowy prefiks skrótu hasła (k-anonimowość) |

Niezależnie od przełączników: gdy biuro wpisze klucz Resend w CRM (Integracje → Powiadomienia, §3.3), e-maile logowania do CRM (jednorazowe linki do ustawienia hasła, które administrator zdecyduje się wysłać e-mailem z panelu) wychodzą z domeny biura przez Resend (`api.resend.com`) — to transfer adresów e-mail personelu do USA. Bez klucza Resend CRM nie wysyła tych e-maili, a linki do ustawienia hasła przekazuje się osobiście z panelu.

## 9. Odpowiedzialności w skrócie

| Zadanie | Biuro | Dostawca |
|---|---|---|
| Konta Hetzner, Cloudflare, domena; rachunki | ✔ | — |
| Włączenie backupu Hetzner, tymczasowe tokeny do testu odtworzenia | ✔ | prowadzi test |
| Osoby: konta CRM i panelu, urządzenia, odbieranie dostępu | ✔ | — |
| Blokada konta Posła | wnioskuje | ✔ (na wniosek biura) |
| Otwieranie okien serwisowych | ✔ | prosi, pracuje w oknie |
| Zatwierdzanie wydań `feature` i poszerzeń ruchu wychodzącego | ✔ | wydaje i opisuje |
| Włączanie funkcji z ruchem zewnętrznym | ✔ (zgoda administratora danych) | — |
| Pakiet odzyskiwania i jego przechowywanie | ✔ | reset po utracie lub wycieku |
| Zgłoszenie naruszenia do UODO (72 h) | ✔ | informuje i dostarcza fakty |
| Zgłoszenia CRA do CSIRT/ENISA | — | ✔ |
| Wydania, monitoring, poprawki bezpieczeństwa | — | ✔ |
