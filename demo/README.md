# Demo — syntetyczne scenariusze

Wszystkie logi są syntetyczne: domena `DEMO`, hosty `*.demo.local`, zmyślone SID
oraz adresy z zakresów dokumentacyjnych (RFC 5737). Nic tu nie pochodzi z prawdziwej
sieci, a skrypty wysyłają dane tylko do lokalnego API Aegis.

- [`fixtures/windows-local-admin-4732.json`](fixtures/windows-local-admin-4732.json):
  jedno zdarzenie z sekcji *Start here* w README.
- [`scenarios/`](scenarios/): pięć scenariuszy z oczekiwanym wynikiem. Każdy plik
  zawiera surowe logi, reguły, które mają zadziałać (z logami-dowodami), liczbę spraw
  i logi kontroli negatywnej, które mają pozostać ciche.

| Scenariusz | Logi | Oczekiwane alerty | Sprawy | Kontrola negatywna |
| --- | --- | --- | --- | --- |
| `windows-new-local-admin` | Windows 4732 | `windows-local-admin-member-added` High | 1 | 4732 do Remote Desktop Users (S-1-5-32-555) |
| `powershell-encoded-command` | Windows 4688 | `powershell-suspicious-command` High | 1 | `powershell -Command Get-Date` |
| `linux-sudo-root-shell` | Linux sudo | `linux-root-session` Medium | 0 | `sudo systemctl status nginx` |
| `rdp-bruteforce-then-success` | 5× Windows 4625, 4624 | korelacje `repeated_authentication_failures` Medium i `possible_bruteforce_compromise` High | 1 | udane logowanie innego konta z tego samego IP |
| `normal-activity` | SSH, sudo, nginx, firewall | brak | 0 | wszystkie 4 logi |

Sprawę otwiera automatycznie tylko alert High lub Critical, dlatego Medium z sudo
zostaje alertem bez sprawy. Zakodowana komenda PowerShell to nieszkodliwe `Get-Date`;
reguła sprawdza kształt wywołania i niczego nie wykonuje.

## Uruchomienie od czystego checkoutu

1. Uruchom stos i ustaw pierwszego administratora: Windows
   [Uruchom Aegis.cmd](../Uruchom%20Aegis.cmd), Linux/macOS
   [Instalacja i Docker](../README.md#instalacja-i-docker).
2. Uruchom wszystkie scenariusze (około 1,5–3 minut, bo korelator live czeka 120 s
   na spóźnione logi):

   ```sh
   python scripts/demo_scenarios.py --username admin
   ```

   Windows bez Pythona na hoście:
   `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\aegis.ps1 -Action scenarios`.
   Lista scenariuszy: `python scripts/demo_scenarios.py --list`; jeden scenariusz:
   `--scenario rdp-bruteforce-then-success`.

Skrypt używa tylko publicznego API, tak jak kolektor i analityk. Dla każdego
scenariusza tworzy nowe źródło, wysyła logi ze znacznikami czasu liczonymi od chwili
wysyłki (`offset_seconds`) i sprawdza cały przepływ:

1. **log → normalizacja**: każdy log przeszedł parser i reguły, nic nie trafiło do kwarantanny;
2. **detekcja/korelacja → alert**: alerty dla źródła to dokładnie oczekiwany zbiór
   (reguła, poziom, typ detekcji), a dowody alertu to dokładnie wskazane logi;
3. **alert → sprawa**: liczba spraw się zgadza i są powiązane z alertami High/Critical;
4. **kontrola negatywna**: ciche logi nie są dowodem żadnego alertu;
5. **duplikaty**: to samo żądanie z tym samym `Idempotency-Key` zwraca tę samą partię;
   te same logi w nowym żądaniu są zgłoszone jako duplikaty tych samych zdarzeń;
   zmieniony log z znanym `source_event_id` jest odrzucony (HTTP 409); po tym nadal
   są dokładnie te same alerty i sprawy.

Wynik lokalnego przebiegu z 2026-12-14 (kopia stosu z `compose.offline.yaml`):

```text
PASS: 5 synthetic scenarios on the real API
  windows-new-local-admin
    logs       2 sent, 1 silent
    alerts     windows-local-admin-member-added (high)
    cases      1
    duplicates same key = same batch; 2 repeated logs = duplicates; changed log = 409
  powershell-encoded-command
    logs       2 sent, 1 silent
    alerts     powershell-suspicious-command (high)
    cases      1
    duplicates same key = same batch; 2 repeated logs = duplicates; changed log = 409
  linux-sudo-root-shell
    logs       2 sent, 1 silent
    alerts     linux-root-session (medium)
    cases      0
    duplicates same key = same batch; 2 repeated logs = duplicates; changed log = 409
  rdp-bruteforce-then-success
    logs       7 sent, 1 silent
    alerts     possible_bruteforce_compromise (high), repeated_authentication_failures (medium)
    cases      1
    duplicates same key = same batch; 7 repeated logs = duplicates; changed log = 409
  normal-activity
    logs       4 sent, 4 silent
    alerts     none, as expected
    cases      0
    duplicates same key = same batch; 4 repeated logs = duplicates; changed log = 409
Open http://localhost:8080/ and review Alerty and Incydenty.
```

Każdy przebieg tworzy nowe źródła, więc można go powtarzać. Źródła są na końcu
wyłączane; alerty i sprawy zostają w panelu do przejrzenia. CI uruchamia ten sam
skrypt na złożonym stosie w workflow *Backend foundation*.

## Testy bez działającego stosu

- `python -m unittest discover -s scripts/tests`: walidacja plików scenariuszy
  (m.in. tylko adresy dokumentacyjne/prywatne, offsety w oknie korelacji live,
  liczba spraw = liczba alertów High/Critical) i logika skryptu na symulowanym API,
  w tym błędy: duplikat zapisany jako nowe zdarzenie, dodatkowy alert po powtórce,
  przyjęty zmieniony log, alert z logu kontroli negatywnej.
- `cd backend && pytest tests/unit/test_demo_scenarios.py`: każdy log przechodzi przez
  prawdziwy parser, reguły pojedynczych zdarzeń dopasowują dokładnie oczekiwane logi,
  a dowody korelacji spełniają etapy reguły, okno czasu i wspólne klucze encji.

## Ograniczenia

- Scenariusze działają w trybie live, więc korelacja wymaga logów z ostatnich 120 s;
  pełny przebieg trwa kilka minut. Tryb replay z manifestem (generator z
  [planu demo](../docs/demo.md)) nie jest jeszcze zaimplementowany.
- Brute force jest pokazany na logach Windows. Linux `sshd` nie ma realm konta, a
  korelator celowo nie łączy samych nazw kont bez realm ani stabilnego ID
  ([korelacja](../docs/correlation-engine.md)), więc te same porażki SSH dają tylko
  zdarzenia, bez alertu korelacji.
- To sygnały do oceny analityka, nie potwierdzenie ataku. Scenariusze nie obejmują
  jeszcze IOC, Sigma, UEBA ani SOAR.
