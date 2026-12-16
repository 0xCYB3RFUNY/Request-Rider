# Функція Passive Traffic: повний lifecycle

> Документація інспектора живого трафіку (Passive Traffic), MITM-проксі та SSE-стрімінгу.
> Архітектура системи: [arkhitektura-ta-api.md](./arkhitektura-ta-api.md).

Passive Traffic — це локальний GoProxy MITM, in-memory Store, SSE-потік,
інспекція і явне збереження вибраного exchange.

## Повна схема

```text
Browser proxy 127.0.0.1:8080
    -> goproxy.ServeHTTP
    -> AlwaysMitm for CONNECT
    -> captureRequest()
    -> Store.Add(pending)
    -> shared transport
    -> target
    -> captureResponse()
    -> Store.Update(same ID)
    -> /events/stream
    -> Django traffic_stream()
    -> Traffic table
```

## 1. Startup

Engine створює `passive.NewStore()`, shared transport і
`passive.NewProxy(store, transport, sourceIPCallback)`. Proxy реєструє:

```text
HandleConnect(AlwaysMitm)
blockFirefoxPush
captureRequest
captureResponse
```

Listener працює на `PROXY_LISTEN_ADDR`, default `127.0.0.1:8080`. HTTPS MITM
використовує локальний `data/ca/ca.crt`; приватний `ca.key` не публікується.

## 2. captureRequest

Browser-driven Target у локальному режимі використовує цей самий proxy
(`PASSIVE_PROXY_URL`, у Docker — `http://engine:8080`), тому його network
evidence отримує active route generation і `source_ip` без прямого обходу
engine. Django передає явний `proxy_mitm_ca` для ізольованого browser context;
upstream TLS перевіряє engine, а browser лише довіряє локальному MITM CA.
Pending event публікується перед fresh source-IP lookup; якщо browser closes
connection раніше, cancel/error update зберігає той самий ID.

1. body читається через `readAndRestore`;
2. оригінальний body відновлюється новим reader;
3. headers flatten-яться;
4. binary body кодується base64;
5. SourceIP callback запускає один свіжий lookup через поточний route для кожного
   exchange; process-wide кеш відсутній, а pending event не чекає на зовнішній
   endpoint перед forwarding target request;
6. створюється Event із `source=proxy`, session, method, URL, host; під час
   Apply/Cancel route pending exchange отримує cancel/error update з тим самим
   ID, а не завершується success через старе з'єднання;
7. Store присвоює ID/cursor і одразу broadcast-ить pending event;
8. ID і start time зберігаються у `ProxyCtx.UserData`.

### Явний capture context

Оператор може створити `TrafficCaptureContext` через
`POST /api/traffic/capture-contexts`. Payload містить `name` та обов’язковий
`project_id` або явний `null`; active Project не підставляється автоматично.
Сервер зберігає opaque token і сам підставляє його у browser-driven Target як
`X-RequestRider-Capture-Context` лише коли browser worker справді використовує
local proxy route; token не повертається browser API, а internal header
видаляється до forwarding upstream.

Go proxy читає header перед upstream forwarding і видаляє його з request, тому
token не потрапляє на ціль і не записується у captured request headers. Django
резолвить token у context, перевіряє URL через Project scope і додає до
`TrafficRecord` fields `capture_context_id` та `scope_status`:

- `in_scope` — URL входить до explicit Project scope;
- `out_of_scope` — evidence зберігається, але не приписується Project;
- `unscoped` — context без Project або без token;
- `invalid_context` — token не знайдено.

Live Traffic/SSE віддає browser-safe `capture_context_id`, назву та
`scope_status`, але не показує token. Деактивація context не видаляє вже
збережені exchanges.

## 3. captureResponse

Upstream використовує той самий `http.Transport`, що Repeater/Intruder.
`captureResponse()`:

1. дістає `captureState`;
2. читає і відновлює response body;
3. бере status, headers, type, size;
4. рахує latency від capture start;
5. оновлює event за тим самим ID;
6. повертає response браузеру.

Якщо response nil через transport/TLS failure, статус не вигадується: event
має explicit `error`.

## 4. Store і SSE

Store зберігає `events`, `subscribers`, `nextID`, `nextCursor`, `replay`.
`Add()` публікує event, `Update()` публікує оновлення, `List()` дає snapshot,
`SubscribeSince(cursor)` атомарно повертає backlog і підписує клієнта.
Повільний subscriber не блокує proxy.

**Контроль пам'яті SSE-черги та сховища (`engine/pkg/passive/passive.go`):**
- Кожен SSE-підписник має обмежену чергу непрочитаних подій (`DefaultMaxSubscriberQueue = 1024`, перевизначається змінною середовища `RR_MAX_SUBSCRIBER_QUEUE`). При переповненні найстаріша непрочитана подія відкидається на місці, щоб один повільний клієнт під час сканування не утримував сотні МБ тіл запитів у RAM.
- Зчитані та витіснені слоти черги й сховища занулюються (`trimEventsInPlace` + `subscriber.queue[0] = Event{}`), а після вичерпання черги базовий масив звільняється (`subscriber.queue = nil`) для негайного повернення пам'яті збирачу сміття Go.

```text
GET /events          snapshot hydration
GET /events/stream   cursor backlog + live events
GET /api/traffic     Django snapshot
GET /api/traffic/stream Django SSE proxy
```

Django читає SSE пострічково і не буферизує повний stream.

## 5. UI, persistence і clear

Traffic table показує source, source IP, host, method, URL, status, size,
content type і actions. View відкриває повний inspector. `Save row` створює
durable `TrafficRecord`; proxy event не потрапляє в History автоматично.

Кнопка в Traffic підписана `Clear`, а не `Refresh`: очищення доходить до
сховища. `DELETE /api/traffic` викликає Store.Clear **і** видаляє
durable-архів `TrafficRecord` з `source="proxy"` — той самий предикат, який
читає `GET /api/traffic/records`. `repeater`, `intruder` і `last-byte` не
чіпаються: це результати History, і кожна вкладка чистить своє. Проксі-обмін
при цьому зникає і з History, бо обидві вкладки читають одну таблицю, а обмін,
який пережив очищення в одній після видалення в іншій, гірший за очищення,
яке означає очищення. Restart engine також видаляє live events.

Project при цьому не втрачає доказів: він тримає власні копії `ProjectExchange`,
які читають `export_bundle` і `project_hub`.

## 6. API і код

```text
GET/DELETE /api/traffic
GET         /api/traffic/records
GET         /api/traffic/record?id=
GET         /api/traffic/detail?id=
GET         /api/traffic/stream
POST        /api/traffic/save
POST        /api/traffic/annotate
GET/POST    /api/traffic/capture-contexts
GET/PATCH/DELETE /api/traffic/capture-contexts/<id>
GET         /events
GET         /events/detail
GET         /events/stream
POST        /events/annotate
```

- [engine/pkg/passive/passive.go](../engine/pkg/passive/passive.go)
- [engine/main.go](../engine/main.go)
- [web/lab/views.py](../web/lab/views.py)
- [web/templates/lab/index.html](../web/templates/lab/index.html)
- [browser-worker/worker.py](../browser-worker/worker.py)
- [web/lab/models.py](../web/lab/models.py)
- [web/lab/test_traffic_capture_context.py](../web/lab/test_traffic_capture_context.py)
- [engine/pkg/ca/ca.go](../engine/pkg/ca/ca.go)
- [web/templates/lab/tabs/_traffic.html](../web/templates/lab/tabs/_traffic.html)


## Code walkthrough: Traffic

### UI handlers

Traffic load calls `GET /api/traffic` for snapshot.
`startTrafficStream` opens `GET /api/traffic/stream` as SSE.
Each event updates the table through `scheduleTrafficRender`.
`Clear` sends `DELETE /api/traffic`, which clears the current live snapshot and
the durable archive in one action. `Load more` (`#traffic-more-btn`) reads
`GET /api/traffic/records` and `GET /api/traffic/record`.
Save row sends `POST /api/traffic/save`.
Annotation sends `POST /api/traffic/annotate` with tags and notes.
Rows keep two quick icons (Inspect, Repeater); the rest hides in the floating
`⋯` menu (`#ctx-menu`, trigger `data-ctx-traffic`): Intruder, Comparer
request/response, Decoder request/response, Tag/note, Copy cURL/JSON, Save
row, Send to Automation, Export PoC (`export-poc`), Auto-Chaining (`chain-workflow`). Re-pressing `⋯` toggles the menu; its header shows
`#id · METHOD host` of the row, and the click never selects the row.

### Режими, керування записом, пошук, експорт та налаштування (`⚙️`)
- **Режими відображення (`.traffic-mode-group`)**: `#traffic-mode-all` (`All Traffic`, за замовчуванням), `#traffic-mode-tools` (`Tool History`), `#traffic-mode-proxy` (`Manual Proxy (FoxyProxy)`).
- **Керування записом (`.traffic-player-group`)**: `#traffic-capture-pause` (`Pause capture`), `#traffic-capture-resume` (`Resume capture`) та індикатор стану `#traffic-capture-status` (за замовчуванням `Recording`).
- **Пошук і сортування**: `#traffic-host-search`, чекбокс `#traffic-select-all`, селект `#traffic-sort` (20 опцій за `timestamp`, `id`, `source`, `host`, `source_ip`, `method`, `url`, `status`, `length`, `mime`) та клікабельне сортування заголовків таблиці (`th.sortable-th`).
- **Експорт та AI**: меню `#traffic-export-all` підтримує формати `json` та `xml`; кнопка `#traffic-send-ai` передає вибрані записи в AI-чат; у верхньому куті є `.tab-faq-trigger` (`❓ FAQ`) та `.tab-settings-trigger` (`⚙️`).
- **Налаштування (`⚙️` → `#tool-pane-traffic`)**: `#setting-traffic-buffer` (`Retention Buffer Size`: `250`, `500`, `1000` [дефолт], `5000`), `#setting-traffic-ring` (`Ring Buffer Mode`, `checked`), `#setting-traffic-hide404` (`Hide 404/304`, `unchecked`), `#setting-traffic-autoscroll` (`Auto-scroll`, `checked`). У `uiPreferences` також наявні `hideStatic: true` і `statusColorBadges: true`.

### Gateway and engine

`views.traffic` branches GET/DELETE, calls engine `/events`.
`traffic_stream` reads SSE line-by-line from engine `/events/stream`.
Go `/events` GET returns `store.List`; DELETE calls `store.Clear`.
Go `/events/stream` replays cursor backlog and flushes small events.
`/events/annotate` validates id/tags/notes and updates Store event.

### Event lifecycle

Active request first creates pending event with an id.
Completion updates the same id with status, headers, body and timing.
Sources include proxy, repeater, intruder and route-check.
SSE cursor is persisted client-side for reconnect/backlog replay.
Django `persist_proxy_history` writes selected/completed proxy events to PostgreSQL.
Save row guarantees durable History for selected Traffic exchange.

### Errors and limits

Malformed stream lines are surfaced as stream/gateway errors.
Missing URL on save gives 400; missing event gives explicit invalid error.
Clear deletes both the Go memory snapshot and the durable `TrafficRecord`
archive rows with `source="proxy"`; Repeater, Intruder and Last-Byte rows are
left alone because each tab clears its own results.
Restart loses unpersisted Go events.
У браузерному UI розмір буфера живого потоку регулюється налаштуванням `Retention Buffer Size` (дефолт `1000` елементів) і `Ring Buffer Mode` (`checked`); на рівні Go engine `Store` жорсткого штучного ліміту до явного `Clear` немає.
Symbols/files: `loadTraffic`, `startTrafficStream`, `renderTraffic`,
`saveTraffic`, `annotateTraffic` in `index.html`; `traffic`,
`traffic_stream`, `save_traffic`, `annotate_traffic` in `views.py`;
Store and handlers in `main.go`, `pkg/passive/passive.go`.

## Трасування повного lifecycle

1. На startup engine створює CA/transport/Store і proxy listener. Browser
   certificate trust потрібен для HTTPS MITM; приватний key не виходить за
   межі локальної CA directory.
2. CONNECT або plain HTTP проходить proxy handler. `captureRequest` знімає
   body без руйнування upstream reader, читає й видаляє internal capture
   header, додає pending event і зберігає capture state у request context.
3. Store присвоює event ID/cursor і broadcast-ить його snapshot/SSE clients.
   UI може показати pending row ще до завершення upstream.
4. Upstream використовує route-aware shared transport. На response
   `captureResponse` читає body, рахує latency, flatten-ить headers і
   оновлює той самий event ID. Transport failure залишає explicit error.
5. Django `/api/traffic` дає snapshot, а `/api/traffic/stream` проксує SSE
   пострічково. Gateway додає browser-safe scope metadata; token не повертається.
   Browser cursor дозволяє reconnect/backlog без повного reload.
6. `renderTraffic` оновлює таблицю через scheduled render, інспектори й
   action buttons. Save/annotate є explicit gateway calls і не виконуються
   автоматично для кожного passive event.
7. Clear видаляє in-memory Store, restart engine робить те саме; вже збережені
   `TrafficRecord` у PostgreSQL залишаються доступними в History.
8. Reload спочатку гідрує snapshot, потім підключає stream із cursor. Якщо
   backlog недоступний, UI показує явний stream error, а не вигадує дані.

### Контрольні точки

`listener → capture pending → cursor/SSE → upstream → update same ID →
render → save/annotate → reconnect/clear` — повний trace Traffic. Для
діагностики перевіряйте event ID, cursor, source, статус pending/completed,
SSE reconnect і різницю між live Store та durable History.
