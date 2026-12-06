# Audyt bezpieczeństwa 2026-12 — gałąź `security/audit-2026-12`

Poprawki z audytu 2026-12 (tropy NV1–NV6, utwardzenie H4/H6, PQC a2/a4/c4) i z ponownego skanu (N-1, D-1…D-3) leżą na gałęzi `security/audit-2026-12`. Gałąź trafia do `main` po kontrakcie 3 (gałęzie `pqc-*`). Opis zabezpieczeń dla biura: [`SECURITY.md`](SECURITY.md).

## Scalenie z kontraktem 3

Siedem plików zmienia i ta gałąź, i kontrakt 3: `worker/src/index.ts`, `worker/test/worker/forms.test.ts`, `updater/legatto_update/chain.py`, `tests/updater/test_updater.py`, `site-publisher/sbin/legatto_publicsite/intake.py`, `tests/publicsite/py/test_intake.py`, `tests/platform/run.sh`. Przy scaleniu:

### M-1. `updater/legatto_update/chain.py` × `pqc-wp2` — scalenie przejdzie bez konfliktu i zepsuje ponowienie

`pqc-wp2` usuwa `Chain._sigs` i weryfikuje podpisy przez `Chain._check(...)` (podpisy PQ). Ta gałąź dodała weryfikację indeksu po ponowieniu (`chain.py:138-139`) jeszcze starym wywołaniem:

```python
res = self.verifier.verify(index_bytes, self._sigs(self.local, const.LAYOUT_INDEX, const.NS_INDEX),
                           const.NS_INDEX, self.required, const.RELEASE_PRINCIPALS)
```

Zmiany nie nachodzą na siebie tekstowo, więc git ich nie zgłosi. Po scaleniu każdy indeks ze złym podpisem dałby `AttributeError` zamiast kodu 10. Po scaleniu `pqc-wp2` zamień te dwie linie na to samo wywołanie, które `pqc-wp2` ma przed ponowieniem:

```python
res = self._check(index_bytes, const.LAYOUT_INDEX, const.NS_INDEX, self.required, const.RELEASE_PRINCIPALS)
```

Sprawdź też, że w pliku nie zostało żadne `self._sigs(`. Wykrywają to `test_unverified_index_mirrors_no_release_documents` i istniejące testy `sig=bad` w `tests/updater/test_updater.py`.

### M-2. `worker/src/index.ts` × `pqc-wp4` — konflikt przy linii podpisu self-testu

W `handleSelftest` zachowaj kolejność:

1. ``env.RL_IP.limit({ key: `st:${ipHash}` })`` — limit per adres (klucz `st:` + HMAC kubełka IP);
2. parsowanie i kontrola `ts`/`nonce`;
3. weryfikacja podpisu (po scaleniu `hs1Verify` z `pqc-wp4` zamiast `ed25519Verify`);
4. dopiero wtedy wspólny `env.RL_SELFTEST.limit({ key: 'selftest' })`.

Błędne rozstrzygnięcie konfliktu usuwa `RL_SELFTEST` albo przenosi go przed podpis (anonimowy klient znów zagłodzi self-test po wdrożeniu). Wykrywa to `worker/test/worker/forms.test.ts` (test limitu wspólnego i testy limitu per adres). `hs1Verify` z `pqc-wp4` zawsze liczy obie połowy podpisu (`worker/src/crypto.ts`), więc anonimowy klient wywoła ML-DSA-65 w JS do 2 razy na minutę na adres. Zwracaj `false` od razu po nieudanej połowie Ed25519 albo przyjmij ten koszt CPU świadomie (limit CPU planu Workers).

### M-3. `site-publisher/sbin/legatto_publicsite/intake.py` × `pqc-wp5` — możliwy konflikt

Konflikt możliwy przy importach i przed `_write_status` (tu: `_read_untrusted`, `_read_untrusted_json`). Miejsca odczytu z katalogów zapisywanych przez kontenery (`inbox/`, `acks/`, `quarantine/`) `pqc-wp5` zostawia w starej postaci. Po scaleniu:

- żaden odczyt z `dirs.inbox`, `dirs.acks`, `dirs.quarantine` nie może iść przez `entry.read_text`, `entry.read_bytes` ani `common.read_json(dirs.…)` — tylko przez `_read_untrusted`/`_read_untrusted_json` (`O_NOFOLLOW|O_NONBLOCK`, `fstat`: plik zwykły, `st_nlink == 1`, limit rozmiaru);
- nowe ścieżki LGF2 z `pqc-wp5`, które czytają z tych katalogów, też muszą przejść przez te funkcje;
- testy `tests/publicsite/py/test_intake.py` (dowiązanie, FIFO, twardy link, za duży plik) muszą przejść także dla kopert LGF2.

### M-4. `tests/platform/run.sh` × `pqc-wp5`

Obie gałęzie dopisują kroki w różnych miejscach. Po scaleniu w pliku ma zostać uruchomienie `python3 /repo/tests/platform/in_container_acme.py` (NV6 i klucz P-384) obok kroków z `pqc-wp5`; `tests/platform/run.sh` musi wypisać wyniki wszystkich trzech części.

### Po scaleniu

- `docs/CONTRACT.md` (opis kodu 21 `legatto-breakglass`) — przy konflikcie zachowaj opis `sets_cut` i obu znaczeń kodu 21 dla `enable`.
- `docs/ONBOARDING-DEVICE.md` pkt 1 — gdy `contract/versions.yml` podniesie Tailscale serwera do ≥ 1.106, usuń zdanie „Serwer biura ma dziś Tailscale 1.104.7…”.
- Uruchom jeszcze raz wszystkie obszary: `tests/updater/run.sh`, `tests/publicsite/run.sh`, `tests/net/run.sh`, `tests/console/run.sh`, `tests/platform/run.sh`, `tests/egress/run.sh`.
