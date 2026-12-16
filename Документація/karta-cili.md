# Функція Target: повний шлях побудови карти

> Документація інструмента побудови карти цілі (Target Site Map & Crawler).
> Архітектура системи: [arkhitektura-ta-api.md](./arkhitektura-ta-api.md).

Target — асинхронний read-only crawler. Django не чекає завершення crawl:
створює job у Go, повертає `map_id`, а UI окремо опитує status.

## Повна схема

```text
Target form
    -> POST /api/target-map
    -> Django target_map()
    -> POST /proxy/target-map
    -> 202 + map_id
    -> Go runTargetMap() goroutine
    -> shared transport -> pages/resources
    -> GET polling
    -> preview + JSON/CSV/tree export
```

## 1. Validation і state

Payload:

```json
{
  "url": "https://example.test/",
  "max_pages": 0,
  "max_depth": -1,
  "delay_ms": 0,
  "same_origin": true
}
```

Engine перевіряє absolute `http/https` URL та non-negative delay. Значення
`max_pages <= 0` і `max_depth < 0` означають необмежений crawl; позитивні
значення залишаються явними user parameters без верхньої межі. `targetMapStart()`
створює cancel context і memory state:

```text
status=running
startURL
maxPages
visited=0
pages=[]
```

Після збереження state background goroutine викликає `runTargetMap`.

## 2. Crawl loop

Crawler підтримує queue URL/depth і visited set. Для кожної URL:

1. перевіряє page/depth/origin parameters;
2. очікує `delay_ms`;
3. робить GET через shared transport (`newCrawlerClient` із увімкненим ALPN `ForceAttemptHTTP2: true` — для HTTPS-цілей краулер автоматично здійснює обхід через HTTP/2);
4. читає status, content type і body;
5. додає URL, depth, status, type і kind у pages;
6. HTML parser знаходить links і forms;
7. static extraction знаходить JS/CSS/JSON references;
8. `robots.txt` обробляється лише як джерело `Sitemap:`-посилань; директиви
   `Allow`/`Disallow` не є policy-фільтром і не блокують crawl. Sitemap і XML
   `<loc>` додаються до queue;
9. нові URL фільтруються через same-origin і visited.

> **Підтримка HTTP/2 у краулерах:**
> - **Статичний краулер:** Завдяки `ForceAttemptHTTP2: true` на вихідному транспорті Go, запити до підтримуваних серверів надсилаються по протоколу HTTP/2 з мультиплексуванням.
> - **Browser-driven краулер (Browser-Worker):** Headless Chromium за замовчуванням нативно використовує протоколи HTTP/2 та HTTP/3 при завантаженні ресурсів, скриптів та виконанні AJAX/Fetch запитів.

JavaScript не виконується. Форми **надсилаються** (GET і POST, як у ZAP Spider): значення — безпечні маркери (`RRCRAWL` для текстових полів, значення з форми для hidden/select/checkbox/radio, `file` пропускається, submit-кнопка передається). Кожна форма надсилається один раз за «формою» (метод + action + імена полів), тому CSRF-токен, що змінюється в кожній відповіді, не створює нескінченний обхід. Same-origin застосовується до action форми. Увага: POST може змінювати стан цілі. Payload-и атак не генеруються.

## 3. Progress і cancel

```text
running -> completed
        -> cancelled
        -> error
```

`GET /proxy/target-map/<id>` повертає progress snapshot і pages. `DELETE`
викликає cancel context; поточний низькорівневий request може завершитись, але
нові queue items не запускаються.

## 4. UI: керування, експорт та передача карти

Панель керування Цілі розділена на два чіткі логічні рівні:

1. **Панель виконання краулера (`.target-run-toolbar`):**
   - **Побудувати карту** (`#target-start`) — запуск статичного або browser-driven обходу.
   - **Пауза** (`#target-pause`) та **Продовжити** (`#target-resume`) — призупинення та поновлення поточного обходу.
   - **Скасувати** (`#target-cancel`) — негайне скасування роботи через `DELETE /api/target-map`.
   - **Перевідправити недоставлені сторінки** (`#target-resend`) — повторний запуск опитування для виявлених ресурсів, що завершилися мережевими збоями.

2. **Смуга експорту та передачі (`.target-transfer-bar`):**
   - **Єдине випадне меню «Експорт ▾» (`#target-export`):** об'єднує 4 формати експорту (**JSON**, **HTML**, **CSV**, **XML**) в одному компактному меню, аналогічно до інших вкладок (Intruder, Scanner, OSINT). Експорт генерується локально з поточного `currentTargetMap` без повторного обходу мережі.
   - **Кнопки швидкої передачі (праворуч):**
     - `🤖 Надіслати карту до AI` (`#target-send-ai`) — прикріплює знімок поточної карти цілі (структуру URL, ендпоінти, виявлені статуси й JS-знахідки) до контексту AI-Агента та перемикає на вкладку Агента для комплексного аналізу поверхні атаки.
     - `🚀 Надіслати до Automation` (`#target-send-automation`) — передає зібрані URL цілі як стартовий датасет у вузли конструктора сценаріїв автоматизації.

Target results не додаються автоматично до History або Traffic, щоб не засмічувати лог сирих запитів. Проте за наявності активного проєкту (`Project`) завершене завдання автоматично індексується у базу знань: ендпоінти потрапляють у `ProjectEndpoint`, а виявлені сторінки, піддомени, сторонні домени та e-mail адреси автоматично додаються як сутності до графу `"Target observations"` у вкладці OSINT. Детальніше див. у [project-hub.md](project-hub.md#автоматична-інтеграція-знахідок-observations-ingest).

## 5. API і файли

```text
POST        /api/target-map
GET/DELETE  /api/target-map?map_id=<id>
POST        /proxy/target-map
GET         /proxy/target-map/<id>
```

- [web/templates/lab/tabs/_target.html](../web/templates/lab/tabs/_target.html)
- [web/lab/views.py](../web/lab/views.py)
- [engine/main.go](../engine/main.go)

### Повні параметри UI та налаштування (`⚙️`)
- **Вибір рушія та браузера**: `#target-engine` (`static` — Static HTTP crawler / `browser` — Browser-driven), `#target-browser` (підтримуються виключно `firefox` за замовчуванням та `chromium`).
- **Browser-driven контролі**: `#target-navigation-timeout` (`min="0"`, дефолт `0`), `#target-auto-wait` (`min="0"`, дефолт `15000` мс), `#target-anti-detect` (`checked`), `#target-proxy-servers` + `#target-proxy-pool-btn`, `#target-browser-profile`, контекст захоплення (`#target-capture-context`, `#target-capture-name`, `#target-capture-project`, `#target-capture-create`).
- **Static crawler контролі**: `#target-accept-language` (`uk-UA,uk;q=0.9`), `#target-retry-attempts` (`min="0"`, дефолт `0`), `#target-timeout` (`min="0"`, дефолт `0`, placeholder `15000`), `#target-failure-pause` (`min="-1"`, дефолт `0`, placeholder `20`), `#target-bypass` (403 bypass ladder).
- **`Automatic pass` (`#target-auto-scope`)**: `#target-auto-forms`, `#target-auto-clicks`, `#target-auto-both` (активний за замовчуванням).
- **Результати та порівняння**: `#target-collapse-all`, `#target-expand-all`, `#target-sort` (12 опцій), `#target-network-filter` (`all`, `xhr`, `document`, `script`, `other`), `#target-compare-maps` (`Compare static/browser`).
- **Налаштування (`⚙️` → `#tool-pane-target`) та кутові дії**: `.tab-faq-trigger` (`❓ FAQ`), `.tab-settings-trigger` (`⚙️` — дефолти `maxPages=0`, `maxDepth=-1`, `delay_ms=0`, `same_origin=true` у UI; у `worker.py` при виклику API без `same_origin` дефолт `False`).


## Code walkthrough: Target

### UI and payload

Target controls read URL, max pages, max depth, delay and same-origin.
Run click builds `{url,max_pages,max_depth,delay_ms,same_origin}`.
It sends `POST /api/target-map`; response returns `map_id`.
UI polls `GET /api/target-map?map_id=id` for progress/pages.
Cancel sends `DELETE /api/target-map?map_id=id`.
The export dropdown serializes JSON, CSV or tree HTML locally. Quick transfer buttons (`#target-send-ai` and `#target-send-automation`) pass the map payload to AI Agent or Automation workflows.

### Django chain

`views.target_map` branches GET, DELETE and POST.
GET/DELETE require numeric `map_id` and call engine GET/DELETE.
POST parses JSON and calls `call_engine('/proxy/target-map', payload)`.
Malformed JSON is 400; engine errors are not hidden.
No Target result is automatically inserted into History or Traffic.

### Go chain

`targetMapStart` validates input and creates in-memory `targetMap` job.
A goroutine runs `runTargetMap` with context cancellation.
Crawler fetches pages through route transport and parses HTML links/forms,
JS/CSS/JSON references, `robots.txt` only for Sitemap references, and sitemap
XML locations. `Allow` and `Disallow` directives are intentionally ignored
because robots.txt is advisory, not an access-control mechanism.
`targetMapStatus` returns status, progress and pages.
DELETE cancels context and status becomes cancelled.

### State and outputs

Each page has URL, depth, status, content_type and kind.
UI stores `currentTargetMap`, filters/sorts visible rows and retains original indexes.
Tree renderer uses page indexes for action buttons after filtering.
Completed map is browser state plus Go memory until export.
Network errors become page/error state or top-level explicit failure.
Same-origin та явні max-параметри перевіряє crawler, а не browser JavaScript.
Symbols/files: `renderTargetMap`, export helpers and polling in `index.html`,
`target_map` in `views.py`, `targetMapStart`, `runTargetMap`,
`targetMapStatus` in `engine/main.go`.

## Деталі cancellation

Start stores the returned `map_id` in active target state.
Polling stops when status is completed, failed or cancelled.
Cancel is explicit and does not imply browser navigation.
A partial pages array remains inspectable after cancellation.
Export uses the last `currentTargetMap`, not a new engine request.
Target pages are not persisted to PostgreSQL or SSE history.

## Трасування повного lifecycle

1. Оператор обирає static або browser-driven engine, navigation/form mode,
   browser runtime, URL, explicit max parameters і optional click/fill actions.
2. UI будує payload і показує review перед запуском. Form mode без action або
   без окремого підтвердження не повинен стартувати.
3. Django перевіряє JSON і передає job у Go. Відповідь `202` із `map_id` є
   прийняттям job, а не завершенням crawl.
4. Go створює context, cancel function, queue, visited set і in-memory status.
   Static crawler читає HTML/resources; browser worker відкриває fixture/target,
   виконує дозволену navigation або form sequence і збирає network evidence.
5. UI poll-ить status, progress, pages/network evidence. Поки job running,
   cancel працює через DELETE і залишає вже зібрані сторінки inspectable.
6. Фінальний стан — completed, cancelled або error. Невдалий page request
   записується як page error, а не перетворюється на вигаданий успіх.
7. Renderer застосовує filter/sort, зберігає original indexes для action
   buttons і формує JSON/CSV/HTML/tree локально без нового crawl.
8. Передача endpoint у Repeater/Intruder/Scanner — це явна browser action;
   у рядках таблиці залишено швидку іконку Repeater, решта ховається у плавуче
   меню `⋯` (`#ctx-menu`, тригери `data-ctx-target`/`data-ctx-network`):
   Intruder, Scanner (network rows), Send to Automation. Повторний клік по
   `⋯` закриває меню; шапка показує `#індекс · URL` рядка.
   Target сам не створює History/Traffic record автоматично.
9. Workspace зберігає inputs і останній snapshot локально, але Go job memory
   зникає після restart, тому завершений результат треба експортувати.

### Lifecycle checkpoints

`review → POST → map_id → poll → evidence/pages → cancel/complete → export`
є canonical trace. Для browser-driven режиму додатково фіксуйте обраний
runtime, режим навігації, fixture URL, state-changing confirmation і фактичні
network rows.

The Go crawler keeps cancellation in the job context.
Status reads the same in-memory map object on every poll.
Gateway does not convert a cancelled job into completed success.

## 4. Аналіз JavaScript Source Maps та AST

Краулер Target автоматично перевіряє виявлені JavaScript-ресурси на наявність карт вихідного коду (Source Maps v3):
- **Виявлення директив**: шукає `//# sourceMappingURL=` та `//@ sourceMappingURL=` (у формі однорядкових та блочних коментарів `/*# ... */`), а також прямі `.map` файли;
- **Інлайнові Data URI**: декодує `data:application/json;base64,...` та URL-encoded джерела без додаткових мережевих запитів;
- **Розкриття структури проєкту**: витягує `sources`, очищує префікси збирачів (`webpack:///`, `vite://`, `turbopack:///`), сигналізує про виявлення чутливих файлів (`.env`, `admin`, `secret`, `auth`, `token`, `config`);
- **AST та синтаксичний видобуток ендпоінтів (`sourcesContent`)**:
  - Маршрути роутерів: Express, Koa, Fastify (`app.get('/api/...')`, `router.post(...)`);
  - Клієнтська навігація: React Router (`<Route path="..." />`, `path: "..."`), Vue, Angular;
  - HTTP-клієнти: `fetch('/...')`, `axios.get(...)`, `axios.post(...)`, `$.ajax(...)`;
  - Файлова конвенція Next.js: `pages/admin/users.tsx` → `/admin/users`, `app/api/.../route.ts` → `/api/...`;
  - Параметри запитів: виділяє параметри шляху (`:id`, `[id]`) та query-параметри;
- **Інтеграція у фронтир обходу**: чисті відносні та same-origin маршрути без невизначених динамічних виразів автоматично додаються до черги краулера (`analysis.links`);
- **Відображення у UI та експорті**: бейдж `JS` на карті Target відображає кількість оригінальних джерел (`sources`), знайдені ендпоінти маркуються типом `sourcemap`, а у вікні знахідок виводяться розкриті чутливі файли проєкту.

---

## 5. Дуальна модель краулінгу: Go Static Crawler vs Browser AJAX/Client Crawler

У сучасних веб-додатках обхід посилань вимагає двох принципово різних підходів залежно від архітектури цільового ресурсу:

### А. Традиційний швидкісний краулер (Static Go Crawler)
- **Розташування**: `engine/internal/crawler`
- **Принцип роботи**: HTTP-клієнт на Go із підтримкою HTTP/2 (`ForceAttemptHTTP2: true`). Job виконується у фоні (асинхронно відносно Django), але сам обхід у `runTargetMap` **послідовний**: черга BFS обробляє один запит за раз, пулу воркерів немає.
- **Застосування**: Обхід статичних посилань, класичного HTML, ресурсів, зображень, файлів. Час обходу визначається не мережею, а послідовною обробкою кожної відповіді (аналіз тіла, парсери посилань): на великих тілах (`phpinfo.php`, PDF ~400 КБ) спостерігалися паузи по 5+ с.
- **Еквівалент у OWASP ZAP**: Відповідає **Traditional Spider**, але додатково парсить JS Source Maps, probe-ить типові шляхи (`targetMapSeedPaths`), `robots.txt`, `sitemap.xml` та `.gitignore`.
- **Відмінності від ZAP Spider (виміряно на DVWA, `max_depth=5`, 2026-11-19)**:
  - Показники нижче виміряні до додавання надсилання форм; з формами на DVWA: без автентифікації 56 URL, з автентифікацією 93 URL.
  - Без автентифікації: наш краулер — 54 URL, ZAP — 7 URL (різниця — seed-probe та сторінки, на які немає посилань).
  - З сесійною cookie: наш — 77 URL, ZAP — 56 URL (65 у скоупі при окремому запуску зі свіжою сесією). У `/vulnerabilities/` ZAP показує більше URL (23 проти 17), бо **надсилає форми** (GET-варіанти на кшталт `sqli/?id=ZAP&Submit=Submit` та POST-запити). Наш краулер тепер теж надсилає форми (див. `target_forms.go`): на DVWA з сесією — 93 URL, з них 30 у `/vulnerabilities/` (GET-варіанти `sqli/?id=RRCRAWL&Submit=Submit`, `xss_r/?name=RRCRAWL`, POST на `upload/`, `exec/`, `xss_s/` тощо).
  - Швидкість: ZAP швидший (1–5 с проти 24–42 с на тому ж стенді). Мережа тут ні до чого (сума часу запитів нашого краулера ≈ 0,4 с); різниця — в послідовній обробці та аналізі кожної відповіді. Причину паузи на великих тілах підтверджено лише за часовою міткою, не профілюванням коду.
  - **Відоме обмеження автентифікованого обходу**: `logout.php` обходиться як звичайна сторінка і знищує сесію; наступні сторінки отримують редирект на `login.php`, але у карті мають статус `200` (ознака — поля `redirects`/`final_url` у записі). Це слід враховувати при інтерпретації покриття.

### Б. Браузерний AJAX та Client-Side краулер (Browser Worker)
- **Розташування**: `browser-worker/worker.py` та `browser-worker/human_input.py`
- **Принцип роботи**: Керований через CDP (Chrome DevTools Protocol) повноцінний рушій **Playwright (Chromium/Firefox/WebKit)**.
- **Можливості**:
  - **Повне виконання JavaScript**: бездоганно обробляє SPA-фреймворки (React, Vue, Angular, Svelte, Next.js);
  - **Клієнтський роутинг**: відстежує зміни стану браузера (`pushState`, `replaceState`, `hashchange`), ловить внутрішні маршрути клієнтських застосунків;
  - **Перехоплення динамічних запитів**: фіксує всі асинхронні запити `fetch()`, `XMLHttpRequest` та WebSocket-трафік;
  - **Емуляція дій людини (`human_input.py`)**: здійснює природні рухи курсору миші, кліки, фокусування та прокручування сторінки, що дозволяє проходити антифрод-скрипти та розгортати приховані меню;
  - **Живий скрінкаст (Screencast)**: інтерактивне спостереження та перехоплення керування браузером прямо у веб-інтерфейсі Request-Rider.
- **Переваги над ZAP AJAX Spider & Client Spider**:
  - ZAP використовує застарілий Selenium/WebDriver, який є ресурсомістким, повільним і схильним до витоків пам'яті;
  - Request-Rider використовує легковажний Playwright із нативною ізоляцією контекстів, повною інтеграцією в MITM-проксі (`:8080`), жорсткими лімітами пам'яті (Chromium `--disable-dev-shm-usage`, `--renderer-process-limit=2`; Firefox `dom.ipc.processCount=2`, `browser.cache.memory.capacity=65536`, `browser.cache.disk.enable=False`, `browser.sessionhistory.max_total_viewers=0`) та відсутністю осиротілих процесів.

---

## 6. Live Browser View, Manual Control та розширені можливості краулера

### А. Живий екран браузера (`Live browser`) та ручне перехоплення керування (`Take control`)
При увімкненні опції **`Live screen`** (`live_view: true`) у browser-driven режимі поруч із вкладкою `Map preview` з'являється вкладка **`Live browser`** (`#target-live-pane`):
- **Стрімінг кадрів без втручання в DOM**: `browser-worker` знімає JPEG-кадри через Playwright `page.screenshot` (`LIVE_VIEW_JPEG_QUALITY=55`, `LIVE_VIEW_TICK_SECONDS=0.65`, `MANUAL_CONTROL_TICK_SECONDS=0.25`) — нічого не інжектується у цільовий DOM, тому `anti_detect` та цілісність сторінки зберігаються. Кадри тримаються лише в пам'яті воркера під приватним ключем `_live` і не серіалізуються в БД Django (`TargetJob.result`).
- **Action telemetry**: візуальний оверлей кліків і курсора (`#target-live-overlay`), стрічка дій (`#target-live-log`, `#target-live-action-bar`), вибір активного воркера (`#target-live-workers`: `Auto` або конкретний `worker_id`), пауза прев'ю (`#target-live-pause`) та розгортання (`#target-live-expand`).
- **Ручне керування (`🎮 Take control` → `▶ Resume crawl`)**:
  - Натискання **`Take control`** призупиняє воркер краулера (`_wait_if_manual_control`), дозволяючи оператору напряму керувати вкладкою браузера (клік, перетягування `drag`, прокрутка `wheel`, введення тексту `type`, клавіші `key` / `↵ Enter`, `← Back`, `↻ Reload`) для проходження CAPTCHA, 2FA або логіну.
  - Натискання **`Resume crawl`** (`release_control`) знімає паузу, і краулер продовжує обхід із оновленими cookies та станом сесії.
- **API-ендпоінти**:
  - `GET /api/target-browser/live?job_id=<id>[&worker_id=<wid>][&since=<seq>]` → проксіюється на `browser-worker` `GET /target/<job_id>/live`.
  - `POST /api/target-browser/control` → проксіюється на `browser-worker` `POST /target/<job_id>/control`. Дозволені дії (`action`): `take_control`, `release_control`, `click`, `drag`, `wheel`, `type`, `key`, `reload`, `back`.

### Б. DOM Sinks Telemetry та розширене покриття обходу
- **Модальний діалог DOM Sinks (`#target-dom-sinks-dialog`)**: клік по бейджу `DOM Sinks (N) · Tainted` відкриває окремий модальний діалог із картками sink-ів, потоками `Tainted Flow` і стектрейсами (з XSS-безпечним екрануванням і кнопкою копіювання), не перекриваючи `#target-tree`. Повна таблиця-довідник усіх бейджів Target доступна у `❓ FAQ` вкладки.
- **Авторизований обхід і максимальне покриття**:
  - Підтримка передачі `cookies` та `custom_headers` (наприклад, `Authorization`) у `browser-worker` (`normalize_input`) і статичний краулер;
  - Обробка SPA hash-routing (`#/`, `#!/`), селекторів Angular/Vue/React `routerlink` і перехоплення XHR/Fetch API-запитів;
  - Автовиявлення й парсинг специфікацій **OpenAPI / Swagger**;
  - Вилучення шляхів із `Disallow:` у `robots.txt`, розбір `/.gitignore`, зондування well-known seed-шляхів (з ігноруванням 404), збір підресурсів (`CSS`, `JS`, зображення) та дедуплікація фінальних URL після редиректів;
  - Дефолтний режим браузерного краулера — `form` (автоматичне заповнення форм і клікання кнопок); для HTTPS-мішеней увімкнено `ignore_https_errors: True`.
