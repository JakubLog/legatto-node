# Dodanie osoby, telefonu lub laptopa do sieci biura

Instrukcja dla administratora biura i nowej osoby w biurze. CRM (`https://app.<domena>`) działa tylko na urządzeniach dodanych do prywatnej sieci biura. Sieć działa przez aplikację **Tailscale** połączoną z serwerem biura (nie z firmą Tailscale). Osoby i ich urządzenia administrator dodaje w panelu biura na stronie **Osoby**. Dodanie jednego urządzenia trwa kilka minut.

W tekście `<domena>` to domena posła, np. `jankowalski.pl`. Opis strony Osoby i ról: `docs/HANDOVER.md` §3.2.

Nazwy opcji w aplikacji Tailscale („Use an alternate server”, „Use an auth key”, „Use a custom coordination server”, „Log in”) są takie same jak na karcie z panelu. W niektórych wersjach aplikacji mogą brzmieć trochę inaczej. Miejsca oznaczone **[do sprawdzenia]** nie zostały jeszcze przećwiczone na prawdziwym telefonie; po pierwszym biurze uzupełnimy je zrzutami ekranu.

## 1. Co jest potrzebne

- Urządzenie: telefon z Androidem albo iPhone; laptop z macOS albo Windows.
- Aktualne oprogramowanie. CRM i panel przyjmują tylko połączenia szyfrowane odpornie na komputery kwantowe (TLS 1.3 z `X25519MLKEM768`), więc potrzebna jest przeglądarka, która to obsługuje: Chrome albo Edge od wersji 131, Firefox na komputerze od 132, Safari na iOS, iPadOS albo macOS 26 **[do sprawdzenia]**. Starsza przeglądarka pokaże błąd połączenia.
- Aplikacja **Tailscale w wersji 1.106 lub nowszej** na każdym urządzeniu. Od tej wersji Tailscale umie hybrydową wymianę kluczy (X25519 + ML-KEM-768), która chroni nagrany dziś ruch przed odszyfrowaniem w przyszłości komputerem kwantowym. Ochrona działa tylko wtedy, gdy obie strony mają wersję ≥ 1.106 (serwer biura ma ją od wydania z kontraktem 3). Starsza aplikacja też się połączy, ale **bez tej ochrony i bez ostrzeżenia**. Wersję sprawdzisz w aplikacji Tailscale (ekran „About" / „O aplikacji") albo poleceniem `tailscale version`. Włącz automatyczne aktualizacje aplikacji w sklepie lub w systemie.
- Administrator biura z dostępem do **panelu biura** (`https://admin.app.<domena>/console/`).
- Czas:
  - telefon z Androidem: klucz z karty jest jednorazowy i ważny **30 minut** („Osoba jest obok mnie”) albo **24 godziny** („Wydrukuję kartę i przekażę później”);
  - iPhone i komputer: osoba i administrator muszą być razem przez ok. 5 minut. Kod z urządzenia jest ważny ok. 15 minut;
  - link do ustawienia hasła w CRM jest jednorazowy i ważny 24 godziny.

## 2. Krok administratora

### 2.1 Nowa osoba: kreator „Dodaj osobę”

Administrator, na urządzeniu biura:

1. Otwiera `https://admin.app.<domena>/console/` i loguje się (hasło + kod z aplikacji uwierzytelniającej).
2. **Osoby → „Dodaj osobę”** (albo skrót „Dodaj osobę” na pulpicie). Kreator ma 5 kroków:
   1. **Kto to jest** — imię i nazwisko, adres e-mail (to login do CRM). Login w sieci biura tworzy się sam.
   2. **Rola** — „Pracownik” (opcja „Tylko przegląda dane (asystent)”) albo „Administrator biura”. Tylko administrator ma dostęp do panelu biura.
   3. **Urządzenie** — „Telefon z Androidem”, „iPhone”, „Komputer” albo „Dodam później”. Dla Androida wybierz ważność klucza: „Osoba jest obok mnie” (30 minut) albo „Wydrukuję kartę i przekażę później” (24 godziny).
   4. **Sprawdź i utwórz** — kod TOTP → „Utwórz dostęp”. Jeśli biuro ma skonfigurowaną wysyłkę e-maili, możesz zaznaczyć „Wyślij link do CRM także e-mailem”.
   5. **Karta** — karta do przekazania.
3. Na ekranie pojawia się **karta do przekazania** z kodami QR:
   - **A** — adres serwera (`https://vpn.<domena>`);
   - **B** — klucz telefonu z Androidem (tylko Android);
   - **C** — link do ustawienia hasła w CRM;
   - **D** — adres panelu biura (tylko administrator);
   - **E** — kod do aplikacji uwierzytelniającej panelu (tylko administrator, tylko na ekranie — nie drukuje się).
4. Administrator drukuje kartę („Drukuj kartę”) albo pokazuje ekran osobie obok. Hasło startowe do panelu i kod E przekazuje tylko z ekranu.

Karta jest pokazana tylko raz. Po zamknięciu strony albo po 10 minutach kodów nie da się odtworzyć — nie zamykaj jej, dopóki osoba nie zeskanuje kodów albo karta się nie wydrukuje. Kartę przekaż osobiście, nie e-mailem ani komunikatorem. Kartę z kluczem ważnym 24 godziny trzymaj jak klucz do biura.

### 2.2 Kolejne urządzenie osoby, która już jest na liście

**Osoby → osoba → „Dodaj urządzenie”**:

- **Telefon z Androidem** — opcjonalna nazwa urządzenia, ważność klucza (30 minut albo 24 godziny), kod TOTP → „Utwórz klucz”. Panel pokaże kody A i B. Dalej jak w §3.1.
- **iPhone** albo **Komputer** — panel pokaże, co robi osoba, i pole na kod. Dalej jak w §2.3.

### 2.3 Zatwierdzenie iPhone'a albo komputera

Gdy osoba połączy iPhone'a (§3.2) albo komputer (§4.2), urządzenie pokazuje stronę z kodem rejestracji `hskey-authreq-…`. Administrator, razem z osobą:

1. Otwiera **Osoby → osoba → „Dodaj urządzenie” → „iPhone”** albo **„Komputer”**. Jeśli urządzenie wybrano już w kreatorze, wystarczy sprawa „Zatwierdź telefon: …” albo „Zatwierdź komputer: …” na pulpicie albo przycisk „Zatwierdź” przy osobie.
2. W polu „Kod z urządzenia” przepisuje kod dokładnie (wielkość liter ma znaczenie) albo wkleja cały adres strony z urządzenia. Wystarczy też ostatnie 24 znaki kodu.
3. Opcjonalnie wpisuje nazwę urządzenia, podaje kod TOTP i klika „Zatwierdź telefon” albo „Zatwierdź komputer”.

**Zatwierdzaj tylko urządzenie, które widzisz.** Kod musi pochodzić z ekranu urządzenia osoby, którą masz przed sobą. Kod od kogoś obcego dałby mu dostęp do CRM.

Po zatwierdzeniu Tailscale na urządzeniu pokazuje „Connected”. Urządzenie administratora dostaje dostęp do CRM i panelu, urządzenie pracownika i asystenta — tylko do CRM.

## 3. Telefon

### 3.1 Android (klucz z karty)

1. Zainstaluj **Tailscale** ze Sklepu Google Play.
2. Otwórz aplikację, ale **nie loguj się** kontem Google ani Microsoft.
3. Stuknij ⋮ (menu) → „Use an alternate server”.
4. Zeskanuj aparatem kod **A**, skopiuj odczytany adres i wklej go w Tailscale.
5. W tym samym menu stuknij „Use an auth key”. Zeskanuj kod **B**, skopiuj klucz i wklej go.
6. Zgódź się na utworzenie połączenia VPN, gdy Android o to zapyta.
7. Gotowe, gdy Tailscale pokazuje „Connected”. Zostaw aplikację włączoną.
8. Upewnij się, że w ustawieniach Tailscale włączone jest „Use Tailscale DNS” — bez tego nazwa `app.<domena>` nie zadziała.

Tak samo działa klucz przekazany przez dostawcę przy instalacji serwera (adres serwera i klucz zamiast kodów A i B).

### 3.2 iPhone (kod do zatwierdzenia)

Aplikacja Tailscale na iPhonie nie przyjmuje jednorazowego klucza przy własnym serwerze biura. Zamiast tego pokazuje kod, który administrator zatwierdza w panelu (§2.3). Zrób to razem z administratorem.

1. Zainstaluj **Tailscale** z App Store.
2. Otwórz aplikację, ale **nie loguj się** kontem Apple, Google ani Microsoft.
3. Wybierz logowanie na innym serwerze („Use a custom coordination server”) i wpisz adres `https://vpn.<domena>` albo zeskanuj kod **A** aparatem i wklej odczytany adres **[do sprawdzenia: gdzie w aplikacji jest ta opcja]**.
4. Stuknij „Log in”. Tailscale pokaże stronę z kodem rejestracji.
5. Pokaż ten ekran administratorowi — zatwierdzi Twój telefon (§2.3).
6. Zgódź się na dodanie konfiguracji VPN.
7. Sprawdź, że „Use Tailscale DNS” jest włączone.

### 3.3 Pierwsze otwarcie CRM na telefonie

1. Włącz Tailscale (przełącznik „Connected”).
2. Zeskanuj kod **C** z karty. Otworzy się strona CRM biura (działa tylko z włączonym Tailscale).
3. Ustaw hasło: co najmniej 12 znaków, wielka i mała litera, cyfra, znak specjalny.
4. CRM pokaże kod do aplikacji uwierzytelniającej (np. Google Authenticator, Aegis). Zeskanuj go tą aplikacją.
5. Kolejne logowania: `https://app.<domena>`, login = Twój adres e-mail. To inne konto niż konto panelu biura.
6. Dodaj stronę do ekranu początkowego, jeśli chcesz mieć ją pod ręką.

## 4. Laptop

### 4.1 Instalacja Tailscale

- **Windows:** pobierz i zainstaluj **Tailscale** ze strony `tailscale.com/download`.
- **macOS:** zainstaluj **Tailscale** (App Store albo `tailscale.com/download`). Jeśli Terminal nie zna polecenia `tailscale`, w menu Tailscale wybierz instalację narzędzia wiersza poleceń („Install CLI”) **[do sprawdzenia]**.

W obu przypadkach **nie loguj się** w okienku Tailscale.

### 4.2 Połączenie kodem do zatwierdzenia (zwykła droga)

Zrób to razem z administratorem.

1. Otwórz **PowerShell jako administrator** (Windows: Start → wpisz „PowerShell” → prawy przycisk → „Uruchom jako administrator”) albo **Terminal** (Mac).
2. Wpisz polecenie z karty i naciśnij Enter:
   ```
   tailscale up --login-server=https://vpn.<domena>
   ```
   (jeśli system zapyta o hasło administratora komputera — podaj je).
3. Otworzy się strona z kodem rejestracji. Pokaż ją administratorowi — zatwierdzi komputer (§2.3).
4. Zezwól na dodanie konfiguracji VPN, gdy system o to zapyta. Po chwili ikona Tailscale pokaże stan „Connected”.

### 4.3 Połączenie kluczem (`--auth-key`)

Ta droga jest dla klucza od dostawcy (przy instalacji serwera) albo z konsoli awaryjnej serwera (`docs/HANDOVER.md` §2.5). Klucz jest jednorazowy i ważny 30 minut.

1. Otwórz PowerShell jako administrator albo Terminal, jak w §4.2.
2. Wpisz polecenie z adresem serwera i kluczem:
   ```
   tailscale up --login-server=https://vpn.<domena> --auth-key=<klucz>
   ```
   Klucz przepisz z ekranu albo dostaniesz polecenie osobiście. Po użyciu klucz do niczego się nie nada.
3. Zezwól na dodanie konfiguracji VPN. Po chwili Tailscale pokaże stan „Connected”.

Urządzenie dodane kluczem z konsoli awaryjnej nie ma właściciela: administrator przypisuje je w Osoby → „Wszystkie urządzenia” → „Przypisz”.

### 4.4 Pierwsze otwarcie

- CRM: kod **C** z karty, dalej jak w §3.3. Potem `https://app.<domena>`, logowanie kontem CRM.
- Panel biura (tylko administrator, tylko z urządzenia biura):
  1. Zeskanuj kod **D** albo wpisz adres `https://admin.app.<domena>/console/`.
  2. Login i hasło startowe są na ekranie administratora (nie ma ich na wydruku).
  3. Panel poprosi o nowe hasło. Wymyśl inne niż do CRM.
  4. Zeskanuj kod **E** z ekranu administratora w tej samej aplikacji uwierzytelniającej co w CRM.

## 5. Gdy coś nie działa

| Objaw | Co zrobić |
|---|---|
| „Klucz wygasł” / „invalid key” (Android, komputer z kluczem) | Klucz był ważny 30 minut albo 24 godziny, albo został już użyty. Administrator: Osoby → osoba → „Dodaj urządzenie” → nowy klucz. |
| Panel: „Serwer nie zna tego kodu albo kod wygasł” (iPhone, komputer) | Kod rejestracji jest ważny ok. 15 minut. Na urządzeniu stuknij „Log in” jeszcze raz (na komputerze: ponownie `tailscale up --login-server=…`) i przepisz nowy kod. |
| Link do CRM (kod C) nie działa | Link jest jednorazowy i ważny 24 godziny; nowy link unieważnia poprzedni. Otwórz go z włączonym Tailscale. Administrator: Osoby → osoba → „Nowy link do CRM”. |
| Aplikacja Tailscale ma wersję starszą niż 1.106 | Zaktualizuj ją ze sklepu albo z `tailscale.com/download` (punkt 1). Połączenie działa i bez tego, ale bez ochrony post-kwantowej. |
| Tailscale połączony, ale `app.<domena>` się nie otwiera | Sprawdź, czy włączone jest „Use Tailscale DNS”. Wyłącz i włącz Tailscale. Na komputerze nie używaj innego VPN w tym samym czasie. |
| CRM działa, panel biura nie | Panel otwiera się tylko z urządzeń administratorów. Jeśli osoba ma zostać administratorem: Osoby → osoba → „Zmień rolę” — jej urządzenia dostaną dostęp do panelu. Panel działa też tylko po IPv6 w sieci biura; jeśli system urządzenia ma IPv6 wyłączone, włącz je. |
| CRM mówi, że konto jest zablokowane | Osoba ma przerwę albo odebrany dostęp. Administrator sprawdza stan w Osoby. |
| Urządzenie nagle straciło dostęp | Rejestracja urządzenia wygasa po 180 dniach; administrator dodaje urządzenie ponownie („Dodaj urządzenie”). Możliwe też, że administrator odłączył urządzenie albo odebrał osobie dostęp. |

## 6. Zgubiony lub skradziony telefon albo laptop

Działaj od razu — w telefonie mogła zostać otwarta sesja CRM.

1. **Zgłoś to administratorowi biura** (telefonicznie, od razu).
2. **Administrator: odłącz urządzenie.** Osoby → osoba → „Odbierz dostęp” → „Zgubione albo skradzione urządzenie” → zaznacz urządzenie → kod TOTP → „Odbierz dostęp”. Albo: Osoby → „Wszystkie urządzenia” → „Odłącz” przy urządzeniu → kod TOTP → „Odłącz urządzenie”. Urządzenie traci dostęp do CRM i panelu natychmiast. Konto osoby w CRM i panelu zostaje, a jej pozostałe urządzenia działają dalej. Zgubione urządzenie można odłączyć każdemu, także Posłowi.
3. **Zmień hasło do CRM**: administrator → Osoby → osoba → „Nowy link do CRM” (§9.1). Jeśli w zgubionym telefonie była aplikacja z kodami 2FA do CRM, użyj zamiast tego „Zgubiony telefon: wyłącz 2FA w CRM i daj nowy link” (kod TOTP): CRM wyłącza 2FA i wylogowuje osobę wszędzie, a panel pokazuje raz nowy link — osoba ustawi hasło i zeskanuje nowy kod na nowym telefonie. Działa dla każdej osoby, także Posła.
4. **Jeśli był w nim kod do panelu biura** (urządzenie administratora): inny administrator w Osoby → ta osoba → „Nowy kod do aplikacji” i „Nowe hasło startowe” (§9.2).
5. **Jeśli podejrzewasz atak na więcej urządzeń albo kont:** Bezpieczeństwo → blokada tymczasowa (`docs/HANDOVER.md` §4.1).
6. **Oceńcie, czy doszło do naruszenia ochrony danych.** Odpowiada za to biuro jako administrator danych; zgłoszenie do UODO trzeba złożyć w ciągu 72 h od stwierdzenia naruszenia (`docs/HANDOVER.md` §7).
7. Nowe urządzenie dodaj według tej instrukcji (Osoby → osoba → „Dodaj urządzenie”).

## 7. Osoba kończy pracę w biurze

Administrator: Osoby → osoba → „Odbierz dostęp” → „Osoba kończy pracę w biurze” → kod TOTP → „Odbierz dostęp”. Panel naraz:

- odłącza wszystkie urządzenia osoby od sieci biura i unieważnia klucze, których jeszcze nie użyła;
- blokuje konto w CRM i wylogowuje je wszędzie (sprawy, notatki i historia z nazwiskiem osoby zostają);
- usuwa konto w panelu biura (jeśli osoba je miała).

Wynik jest osobno dla każdego systemu. Gdy coś się nie uda, kliknij „Spróbuj ponownie”; osoba jest wtedy w zakładce „Byłe osoby” z przyciskiem „Dokończ odbieranie”. Nie możesz odebrać dostępu sobie ani ostatniemu administratorowi biura (najpierw dodaj drugiego). Konto Posła blokuje tylko dostawca na wniosek biura.

Potem zmień wspólne hasła, które ta osoba znała (np. Wi-Fi biura, skrzynka biura), i odbierz klucze do biura. Gdy osoba wraca: Osoby → „Byłe osoby” → „Dodaj ponownie” (dostanie nową kartę).

## 8. Przerwa (urlop, choroba)

Administrator: Osoby → osoba → „Odbierz dostęp” → „Przerwa (urlop, choroba)” → kod TOTP. Logowanie do CRM i do panelu jest zablokowane, osoba zostaje wylogowana z CRM wszędzie, a urządzenia zostają w sieci biura. W czasie przerwy panel nie wyda tej osobie nowego linku ani klucza i nie zatwierdzi jej urządzenia.

Koniec przerwy: Osoby → osoba → „Zakończ przerwę” → kod TOTP.

## 9. Zapomniane hasło albo zgubiony kod

### 9.1 CRM

Zapomniane hasło do CRM: gdy biuro ma skonfigurowaną wysyłkę e-maili (Resend), osoba sama klika „Nie pamiętam hasła” na stronie logowania CRM i dostaje link e-mailem. W każdym przypadku działa też: administrator → Osoby → osoba → „Nowy link do CRM” → kod TOTP. Panel tworzy nowy jednorazowy link (24 godziny) do ustawienia hasła; poprzedni link przestaje działać.

- **Bez wysyłki e-maili (Resend):** administrator przekazuje link osobiście.
- **Z wysyłką e-maili** (CRM → Integracje → Powiadomienia): administrator może dodatkowo zaznaczyć „Wyślij link także e-mailem”.

Zgubiona aplikacja z kodem do CRM: „Nowy link do CRM” nie resetuje 2FA. Administrator panelu → Osoby → osoba → „Zgubiony telefon: wyłącz 2FA w CRM i daj nowy link” (kod TOTP; dla każdej osoby, także Posła): 2FA wyłączone, sesje unieważnione, nowy link pokazany raz.

### 9.2 Panel biura

- **Nowy telefon, stary jeszcze działa:** Moje konto (stopka menu) → „Nowy kod do aplikacji”. Potwierdzasz go starym kodem, nowy skanujesz na następnym ekranie.
- **Zmiana własnego hasła:** Moje konto → „Hasło do panelu”.
- **Zgubiony telefon z kodem albo zapomniane hasło:** inny administrator otwiera Osoby → Twoja osoba → „Nowy kod do aplikacji” (zeskanuj go przy nim) albo „Nowe hasło startowe” (przy logowaniu panel poprosi o własne hasło).
- **Nie ma innego administratora:** konto awaryjne z pakietu odzyskiwania (`docs/HANDOVER.md` §2.4).
