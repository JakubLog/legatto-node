# Przekazanie systemu biuru

Dokument dla posła i admina biura. Opisuje, co biuro dostaje, jak przechowywać pakiet odzyskiwania i co można zrobić samodzielnie w panelu biura. Model zaufania: `docs/SECURITY.md`.

## 1. Co biuro dostaje

| Element | Gdzie | Kto ma dostęp |
|---|---|---|
| Serwer (VPS) z CRM Legatto | projekt Hetzner Cloud biura — biuro jest właścicielem (Owner) | biuro; dostawca tylko w oknie dostępu serwisowego otwartym przez biuro |
| Prywatna sieć biura (tailnet, WireGuard) | serwer działa jako koordynator pod `vpn.<domena>` | urządzenia dodane przez biuro w panelu |
| CRM | `https://app.<domena>` — tylko z urządzeń w sieci biura | personel z kontem w CRM |
| Panel biura | `https://admin.app.<domena>/console/` — tylko z **urządzeń biura** | konta panelu (hasło + kod TOTP) |
| Strona startowa urządzenia biura | `https://admin.app.<domena>/` — tylko z **urządzeń biura**; odnośniki do CRM, CRM w trybie administratora (`/biuro`, stały baner „Tryb administratora”: konta, reset 2FA, eksport danych, linki logowania), panelu biura i strony posła | bez logowania (same odnośniki) |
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
- kontakty incydentów (karta).

Pakiet jest zaszyfrowany (`age`, hasło z 10 słów). Karta do wydruku zawiera szyfrogram jako kody QR i ponumerowane linie tekstu z sumą kontrolną — **bez hasła**.

### 2.2 Jak wygenerować (jednorazowo)

Panel → Pakiet odzyskiwania. Proces jest prowadzony krok po kroku i **jednorazowy**:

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

- Utrata wszystkich kont panelu: zaloguj się do panelu kontem `awaryjny` z urządzenia biura.
- Utrata wszystkich urządzeń biura: konsola VPS w Hetzner → konto `recovery` → rejestracja nowego urządzenia (§2.5).
- Utrata serwera i backupu: klucz formularza jest jedyną drogą do odczytania zgłoszeń, które czekają w kolejce Cloudflare (retencja 14 dni). Repo nie ma dziś narzędzia do importu tego klucza ani do odczytu kolejki poza serwerem biura — odzyskanie zgłoszeń wymaga pracy dostawcy.

### 2.5 Dostęp awaryjny z konsoli VPS

Gdy w tailnecie nie zostało żadne urządzenie biura albo panel nie działa:

1. Zaloguj się w Hetzner Console (biuro jest Ownerem projektu) → serwer → **Console**, użytkownik `recovery`, hasło z pakietu odzyskiwania.
2. Rejestracja nowego urządzenia biura:
   ```sh
   sudo legatto-tailnet enroll --kind office-device --actor '{"kind":"office-admin","id":"recovery"}' --json
   ```
   Wynik zawiera `login_server` i jednorazowy `key` (ważny 30 min). Dalej jak w `docs/ONBOARDING-DEVICE.md` §4 (polecenie `tailscale up` na komputerze).
3. Okno serwisowe dla dostawcy, gdy panel nie działa:
   ```sh
   sudo legatto-breakglass enable --hours 4 --reason "awaria panelu, prośba biura" --actor '{"kind":"office-admin","id":"recovery"}'
   ```
4. Po odzyskaniu dostępu poproś dostawcę o reset pakietu i wygeneruj w panelu nowy (poprzednie konto awaryjne traci ważność).

## 3. Panel biura

Adres: `https://admin.app.<domena>/console/`. Otwiera się tylko z urządzenia biura w sieci biura (urządzenie pracownika ma dostęp tylko do CRM). Działa też na telefonie (menu pod przyciskiem w lewym górnym rogu). Logowanie: login, hasło, kod TOTP. Jak w banku: po **5 minutach bez aktywności** panel sam wylogowuje i wraca do logowania (minutę wcześniej pokazuje ostrzeżenie z przyciskiem „Zostań zalogowany”); najpóźniej po 8 h. Pięć błędnych kodów TOTP w 15 min blokuje konto. Przycisk „Otwórz CRM biura” prowadzi do CRM, a w CRM administrator ma w menu „Panel administratora biura”.

Pierwsze konto zakłada biuro przy instalacji kodem jednorazowym od dostawcy (`/console/konfiguracja`, ważny 24 h, tylko z urządzenia biura). Po pierwszym logowaniu panel prowadzi przez **pierwszą konfigurację** (do jej zakończenia pozostałe strony są niedostępne, poza blokadą awaryjną): kontakty incydentów (wymagane), konto Posła w CRM (§3.1), przegląd ustawień domyślnych z oznaczeniem, co jest włączone domyślnie i co można wyłączyć (automatyczne poprawki bezpieczeństwa, funkcje z ruchem zewnętrznym), drugi administrator i urządzenia personelu, pakiet odzyskiwania, podsumowanie. Potem panel działa w zwykłym układzie.

| Strona | Co można zrobić |
|---|---|
| Pulpit | ostrzeżenia (blokada, brak konta Posła w CRM, niezapisany pakiet odzyskiwania, komponenty wymagające uwagi) i stan aktualizacji, dostępu serwisowego, kopii bazy, testu odtworzenia, formularza, publikacji strony, certyfikatu, ruchu wychodzącego, dziennika audytu, trybu bezpieczeństwa |
| Pierwsze konto CRM | tylko dopóki CRM nie ma konta Posła ani Administratora: konto Posła z jednorazowym linkiem (§3.1) |
| Bezpieczeństwo | blokada tymczasowa i czarna skrzynka (§4.1) |
| Wydania | zainstalowana wersja i kanał; oczekujące wydania z opisem zmian, poprawkami bezpieczeństwa i poszerzeniami ruchu wychodzącego; zatwierdzenie (w oknie nocnym, opcjonalnie „nie wcześniej niż", albo „Zainstaluj teraz"), odrzucenie, wycofanie, włączenie i wyłączenie automatycznych poprawek bezpieczeństwa |
| Dostęp serwisowy | otwarcie i zamknięcie okna dla dostawcy; podsumowania okien (logowania SSH, polecenia sudo, uruchomienia Ansible, spójność dziennika) |
| Funkcje | włączanie i wyłączanie funkcji z ruchem zewnętrznym (§6) |
| Urządzenia | klucze rejestracji urządzeń (z kodami QR), lista urządzeń, usuwanie, lista personelu |
| Pakiet odzyskiwania | §2 |
| Eksport danych | pełny eksport serwera (§6.3) i odnośnik do czytelnego eksportu w CRM (§6.2) |
| Kontakty incydentów | osoby zgłaszające naruszenia do UODO, zastępca, IOD (§7) |
| Konta panelu | dodawanie kont (hasło startowe + QR do TOTP), nowy kod TOTP, hasło tymczasowe, usuwanie; zmiana własnego hasła |

### 3.1 Pierwsze konto w CRM

Nowy CRM nie ma żadnego konta, a konta zakłada w nim tylko zalogowany Poseł. Pierwsze konto — Posła — zakłada się więc w panelu biura: w pierwszej konfiguracji (krok „Konto CRM”) albo na stronie „Pierwsze konto CRM” (w menu i na pulpicie, dopóki CRM nie ma konta Posła ani Administratora z ustawionym hasłem).

1. Wpisz imię i nazwisko oraz adres e-mail Posła (to jego login do CRM) i potwierdź kodem TOTP.
2. Panel pokaże **jednorazowy link** (tekst i kod QR) — bez hasła. Przekaż go Posłowi osobiście, nie e-mailem ani komunikatorem: kto ma link, ustawi hasło do konta. Link znika z serwera po 10 minutach, jest ważny 24 godziny i działa raz.
3. Poseł otwiera link na urządzeniu w sieci biura, ustawia własne hasło, a CRM od razu wymaga włączenia uwierzytelniania dwuskładnikowego (aplikacja TOTP). Kolejne logowania: `https://app.<domena>`.
4. Kolejne konta (pracownicy, asystenci, Administrator) zakłada Poseł w CRM (Administracja → Użytkownicy).

Dlaczego link, a nie hasło: ani panel, ani dostawca nie znają hasła Posła, a nowy serwer nie potrzebuje do tego dostawcy poczty e-mail (link nie jest wysyłany). Zgubiony albo wygasły link: wpisz na tej samej stronie ten sam adres — powstanie nowy link do tego samego konta (poprzedni przestaje działać). Inny adres panel odrzuci, dopóki pierwsze konto czeka na aktywację. Gdy Poseł ustawi hasło, strona znika; zakładanie kont wraca wyłącznie do CRM.

Każda akcja zmieniająca stan wymaga kodu TOTP i trafia do dziennika audytu z nazwą urządzenia, z którego ją wykonano.

## 4. Dostęp serwisowy (break-glass)

Domyślnie dostawca **nie ma** dostępu do serwera. Gdy potrzebna jest praca serwisowa (aktualizacja konfiguracji, awaria, test odtworzenia):

1. Dostawca prosi o okno i podaje powód.
2. Panel → Dostęp serwisowy → wybierz czas (1–8 h), wpisz powód (10–500 znaków; będzie widoczny w dzienniku) → „Otwórz dostęp serwisowy" + kod TOTP.
3. Okno zamyka się samo po czasie. Możesz je zamknąć wcześniej: „Zamknij dostęp teraz" — zamknięcie zrywa trwające sesje.
4. Po zamknięciu w tabeli „Okna dostępu i podsumowania" sprawdź: kto się logował, jakie polecenia wykonał, czy uruchamiano Ansible i czy dziennik jest spójny.

W oknie dostawca ma pełne uprawnienia administratora serwera. Ochroną jest wtedy Twoja zgoda, limit czasu i zapis wszystkiego, co zrobi.

Gdy panel nie działa, okno można otworzyć z konsoli VPS kontem `recovery` (§2.5).

### 4.1 Blokada tymczasowa i czarna skrzynka

- **Blokada tymczasowa** (w panelu biura, kod TOTP, powód 10–500 znaków): CRM natychmiast przestaje działać dla wszystkich — pracowników i urządzeń biura — wszyscy zostają wylogowani, a otwarte okno serwisowe się zamyka. Panel biura działa dalej z urządzeń biura; tam blokadę zdejmujesz. Dane nie są szyfrowane, usługi działają. Gdy trzeba, możesz w trakcie blokady świadomie otworzyć dostawcy okno serwisowe. Użyj, gdy np. zginął laptop z zalogowanym CRM albo podejrzewasz przejęcie konta.
- **Czarna skrzynka** (kod TOTP i wpisanie identyfikatora biura jako potwierdzenie): na wypadek poważnego incydentu. Serwer odcina dostęp całego biura (także panelu), zatrzymuje CRM i szyfruje bazę, pliki, lokalne kopie bazy i klucze danych do klucza dostawcy, a jawne kopie usuwa. **Biuro nie może jej zdjąć samo** — odszyfrowuje tylko dostawca (logując się po SSH). Monitoring dostawcy dostaje sygnał od razu. Kopie Hetzner sprzed włączenia zostają; o nich decyduje Owner projektu Hetzner po incydencie. W trybie czarnej skrzynki eksport i aktualizacje są niedostępne.
- Obie akcje są zapisane w dzienniku audytu (kto, kiedy, powód).

## 5. Wydania i aktualizacje

- **Poprawki bezpieczeństwa** (`security`) instalują się same w nocnym oknie instalacji, po przejściu przez serwer testowy dostawcy i minimalnych opóźnieniach (biura pilotażowe ≥ 2 h, pozostałe ≥ 4 h od zobaczenia wydania). Możesz wyłączyć automat (Wydania → „Wyłącz automatyczne poprawki"); dostawca widzi to w monitoringu, a każda poprawka będzie czekać na Twoją zgodę.
- **Zmiany funkcjonalne** (`feature`) **nigdy nie instalują się bez Twojej zgody.** Przed zatwierdzeniem przeczytaj „Opis zmian" i sprawdź stan „czeka na Twoją decyzję". Zatwierdzone wydanie instaluje się w najbliższym oknie instalacji (albo nie wcześniej niż wskazany czas). „Zatwierdź i zainstaluj teraz" pomija tylko nocne okno: instalacja rusza od razu, ale nie wcześniej niż po obowiązkowym opóźnieniu kanału („Najwcześniejsza instalacja"); na kilka minut CRM jest wtedy niedostępny — wybieraj to poza godzinami pracy biura albo po uprzedzeniu zespołu.
- **Poszerzenie ruchu wychodzącego.** Jeśli wydanie dodaje nowy adres zewnętrzny, panel pokazuje tabelę „Poszerzenie ruchu wychodzącego — wymaga Twojej zgody" (rola, host, port). Bez Twojej zgody nie zainstaluje się całe wydanie, także poprawka bezpieczeństwa.
- **Odrzucenie** — „Odrzuć wydanie" z powodem; dostawca zobaczy to w monitoringu.
- **Wycofanie** — Wydania → „Wycofaj wydanie" przywraca poprzednie obrazy, konfigurację i programy; baza danych zostaje bez zmian. Nieudana instalacja wycofuje się sama.
- Stan „zablokowane — wymaga prac serwisowych" oznacza, że wydanie potrzebuje zmiany, którą wolno zrobić tylko w oknie dostępu serwisowego.

## 6. Backup i eksport danych

### 6.1 Backup Hetzner (włącza biuro)

Jedyną kopią poza serwerem jest wbudowany backup Hetzner: 7 dziennych obrazów całego dysku w projekcie biura.

1. Konsola Hetzner → serwer → Backups → włącz (biuro jako Owner; dostawca nie ma tokenu ani roli w projekcie).
2. Przekaż dostawcy okno backupu, które pokazuje Hetzner (np. `22-02` UTC). Serwer wykonuje spójny zrzut bazy 60 min przed tym oknem, więc każdy obraz zawiera aktualną kopię bazy.
3. Bez włączonego backupu monitoring pokazuje brak kopii i alarm.

Co miesiąc serwer sam sprawdza, czy ostatni zrzut bazy daje się odtworzyć. Okresowo dostawca sprawdza, czy daje się odtworzyć obraz Hetzner: biuro otwiera okno serwisowe i tworzy **tymczasowy** token API Hetzner, który dostawca wpisuje w test na osobnym, odizolowanym klonie serwera; po teście klon jest usuwany, a biuro usuwa token.

Świadomie przyjęte ograniczenia: kopie nie są szyfrowane kluczem biura (Hetzner ma do nich dostęp), są u tego samego dostawcy i na tym samym koncie co serwer, nie ma kopii tygodniowych ani miesięcznych. Szczegóły: `docs/SECURITY.md` §7.

### 6.2 Ręczny eksport danych posła

Niezależnie od backupu poseł może pobrać dane z CRM: strona eksportu danych w CRM, dostępna wyłącznie pod `https://admin.app.<domena>` (z urządzenia biura), dla posła z włączonym 2FA. Wynik to plik ZIP chroniony hasłem (AES-256), bez sekretów; każdy eksport zapisuje się w dzienniku audytu aplikacji. Zalecenie: eksport co miesiąc, przechowywany offline jak pakiet odzyskiwania.

### 6.3 Pełny eksport serwera (panel biura)

Panel → Eksport danych → „Pełny eksport serwera" (kod TOTP). Serwer składa jedno zaszyfrowane archiwum z **całą bazą danych CRM** i **wszystkimi plikami z magazynu plików (Storage)**; trwa to od kilku minut do kilkudziesięciu, zależnie od ilości danych. Gdy archiwum jest gotowe, panel pokazuje **raz** hasło z dziesięciu słów i przycisk pobrania pliku `legatto-eksport-<biuro>-<data>.tar.age`. Plik i hasło są dostępne **przez 10 minut**, potem serwer usuwa je bezpowrotnie — pobierz plik i zapisz hasło od razu. Hasło nie trafia do logów ani do dziennika audytu; dziennik zapisuje tylko, kto i kiedy zlecił eksport, oraz sumę SHA-256 pliku. W trybie czarnej skrzynki eksport jest niedostępny.

Otwarcie archiwum (dowolny komputer z programem age, https://age-encryption.org):

```
age -d -o eksport.tar legatto-eksport-<biuro>-<data>.tar.age   # age zapyta o hasło (10 słów)
tar -xf eksport.tar
```

W środku: `README.txt` (ta sama instrukcja), `db/postgres.dump` (cała baza w formacie `pg_dump` custom — podgląd zawartości: `pg_restore -l db/postgres.dump`), `db/globals.sql` (role bazy), katalog `storage/` (pliki z CRM; nazwy i typy plików opisuje tabela `storage.objects` w bazie) i `manifest.json` (sumy SHA-256 wszystkich plików do sprawdzenia integralności). Pliki ze `storage/` można przeglądać od razu. Odtworzenie bazy na nowym serwerze wymaga tej samej wersji obrazu bazy i klucza Vault z pakietu odzyskiwania — wykonuje je dostawca razem z biurem.

Archiwum zawiera dane osobowe, także szczególnych kategorii (RODO art. 9): przechowuj je zaszyfrowane (nie rozpakowane) na nośniku pod kontrolą biura, hasło osobno, i nie wysyłaj ich pocztą.

## 7. Kontakty incydentów

Biuro jest **administratorem danych** i samo zgłasza naruszenia ochrony danych osobowych do UODO w ciągu 72 h (RODO art. 33). Dostawca zgłasza incydenty bezpieczeństwa produktu do CSIRT/ENISA (CRA art. 14) i powiadamia osoby wskazane przez biuro.

Panel → Kontakty incydentów: osoba zgłaszająca do UODO (wymagana), zastępca, IOD (jeśli wyznaczony), uwagi. Dane trafiają do pakietu odzyskiwania; nie trafiają do monitoringu dostawcy. Po zmianie kontaktów wygeneruj nowy pakiet.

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

Niezależnie od przełączników: e-maile logowania do CRM (potwierdzenia, reset hasła) wychodzą z domeny biura przez Resend (`api.resend.com`) — to transfer adresów e-mail personelu do USA.

## 9. Odpowiedzialności w skrócie

| Zadanie | Biuro | Dostawca |
|---|---|---|
| Konta Hetzner, Cloudflare, domena; rachunki | ✔ | — |
| Włączenie backupu Hetzner, tymczasowe tokeny do testu odtworzenia | ✔ | prowadzi test |
| Urządzenia, personel, konta panelu | ✔ | — |
| Otwieranie okien serwisowych | ✔ | prosi, pracuje w oknie |
| Zatwierdzanie wydań `feature` i poszerzeń ruchu wychodzącego | ✔ | wydaje i opisuje |
| Włączanie funkcji z ruchem zewnętrznym | ✔ (zgoda administratora danych) | — |
| Pakiet odzyskiwania i jego przechowywanie | ✔ | — |
| Zgłoszenie naruszenia do UODO (72 h) | ✔ | informuje i dostarcza fakty |
| Zgłoszenia CRA do CSIRT/ENISA | — | ✔ |
| Wydania, monitoring, poprawki bezpieczeństwa | — | ✔ |
