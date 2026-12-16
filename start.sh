#!/usr/bin/env bash
#
# Request-Rider — єдиний скрипт запуску.
#
# «Команды проверки».
#
#   ./start.sh             майстер / інтерактивний вибір компонентів (у TTY), встановити й підняти стек
#   ./start.sh --deps      показати карту всіх залежностей (стан, зв'язки з вкладками, команди)
#   ./start.sh --install <comp[,comp2,...]>
#                          легко встановити та запустити окрему залежність (gvm, nuclei, tor,
#                          browser, chromium, httpx, ollama, msfdb, agents або all) і зберегти у профіль
#   ./start.sh --enable <comp[,...]>   увімкнути компонент(и) у збереженому профілі data/startup.conf
#   ./start.sh --disable <comp[,...]>  вимкнути компонент(и) у збереженому профілі data/startup.conf
#   ./start.sh --yes (-y)  без інтерактивного меню (збережений профіль data/startup.conf або env-змінні)
#   ./start.sh --check     те саме + go test (-race), Django tests, node --check
#   ./start.sh --status    нічого не встановлювати, лише показати стан
#   ./start.sh --stop      зупинити те, що підняли попередні запуски цього скрипта
#   ./start.sh --restart   --stop, потім запуск
#   ./start.sh --restart-engine
#                         перебудувати engine, якщо вихідники новіші, і
#                         перезапустити ТІЛЬКИ рушій. web, postgres, redis
#                         і browser-worker лишаються ввімкненими.
#
# Навіщо окремий прапорець: зміни в engine не можуть підхопитися, поки
# працює процес зі старого бінарника, а `--restart` гасить увесь стек —
# разом із браузером, відкритими сесіями та довгим сканом. Виміряно
# 2026-10-06: engine жив із 13:53, бінарник зібрано 13:07, 31 вихідник
# новіший, і оператор бачив UI, зібраний до правок.
#
# `--stop` і `--restart` працюють не з пам'ятю процесу, а з файлом стану
# `data/stack.state`: попередній запуск міг завершитися разом із терміналом,
# і тоді ніхто не пам'ятає, які PID-и наші. Запис робиться на старті кожного
# процесу, а `--stop` гасить лише те, що записано **і** що досі має той самий
# starttime — перероблений PID не наш, а чужі процеси не записуються взагалі.
#
# Принцип «є на машині — йдемо до наступного рядка»: кожен крок спершу
# перевіряє, чи вже готово, і лише тоді встановлює. Нічого не ставиться
# двічі, тому повторний запуск нічого не ламає.
#
# Кожна змінна нижче перекривається зовнішнім оточенням, тому скрипт
# працює і на сусідньому стенді, не ламаючи його.

set -Eeuo pipefail

# Права на журнали: лише власник.
#
# Виміряно на цій машині: `umask` = 002, тому кожен журнал, створений перенаправленням
# `>>`, виходив з правами 0664 — тобто читається **будь-ким користувачем на машині**.
# `engine.log` серед них. Для інструмента, чий продукт — доказ, це не «дрібниця
# гігіени», а саме те, через що доказ не належить тому, хто його отримав.
#
# Ставиться до будь-якого створення файлів, бо `umask` діє на момент створення, а не
# постфактум: chmod після старту не допоможе файлу, який уже відкритий іншим процесом.
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Абсолютний шлях до цього файла. `drop_root_privileges` перезапускає
# скрипт після зниження прав, і йому треба знати, який саме файл
# перезапускати. Ім'я з `BASH_SOURCE[0]` тут не годиться: під `sudo
# ./start.sh` воно містить шлях, який не збігається з тим, під яким
# працює вже виконуваний процес, — і перезапуск пішов би не туди.
SELF_PATH="$ROOT_DIR/$(basename "${BASH_SOURCE[0]}")"

# ─────────────────────────── Конфігурація ───────────────────────────

RUN_CHECK=0
RUN_STATUS_ONLY=0
RUN_DEPS_ONLY=0
RUN_STOP_ONLY=0
RUN_RESTART=0
RUN_RESTART_ENGINE=0
RUN_INSTALL_LIST=""
RUN_ENABLE_LIST=""
RUN_DISABLE_LIST=""
RUN_NON_INTERACTIVE="${RR_NON_INTERACTIVE:-0}"
RUN_FORCE_INTERACTIVE="${RR_INTERACTIVE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check)   RUN_CHECK=1 ;;
    --status)  RUN_STATUS_ONLY=1 ;;
    --deps|--components) RUN_DEPS_ONLY=1 ;;
    --stop)    RUN_STOP_ONLY=1 ;;
    --restart) RUN_RESTART=1 ;;
    --restart-engine) RUN_RESTART_ENGINE=1 ;;
    --install)
      shift
      [ "$#" -gt 0 ] || { printf 'start.sh: --install потребує список компонентів (див. --deps)\n' >&2; exit 2; }
      RUN_INSTALL_LIST="${RUN_INSTALL_LIST:+$RUN_INSTALL_LIST,}$1"
      ;;
    --install=*)
      RUN_INSTALL_LIST="${RUN_INSTALL_LIST:+$RUN_INSTALL_LIST,}${1#--install=}"
      ;;
    --enable)
      shift
      [ "$#" -gt 0 ] || { printf 'start.sh: --enable потребує список компонентів (див. --deps)\n' >&2; exit 2; }
      RUN_ENABLE_LIST="${RUN_ENABLE_LIST:+$RUN_ENABLE_LIST,}$1"
      ;;
    --enable=*)
      RUN_ENABLE_LIST="${RUN_ENABLE_LIST:+$RUN_ENABLE_LIST,}${1#--enable=}"
      ;;
    --disable)
      shift
      [ "$#" -gt 0 ] || { printf 'start.sh: --disable потребує список компонентів (див. --deps)\n' >&2; exit 2; }
      RUN_DISABLE_LIST="${RUN_DISABLE_LIST:+$RUN_DISABLE_LIST,}$1"
      ;;
    --disable=*)
      RUN_DISABLE_LIST="${RUN_DISABLE_LIST:+$RUN_DISABLE_LIST,}${1#--disable=}"
      ;;
    -y|--yes|--non-interactive) RUN_NON_INTERACTIVE=1 ;;
    -i|--interactive) RUN_FORCE_INTERACTIVE=1; RUN_NON_INTERACTIVE=0 ;;
    -h|--help)
      # Друкуємо лише шапку-коментар над `set -Eeuo pipefail`, щоб
      # довідка не тягнула за собою весь код.
      sed -n '2,/^set -Eeuo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'
      exit 0
      ;;
    *)
      printf 'start.sh: невідомий аргумент %s (див. --help)\n' "$1" >&2
      exit 2
      ;;
  esac
  shift
done

# Запам'ятовуємо змінні, явно задані в оточенні до завантаження data/startup.conf,
# щоб пріоритет завжди був: CLI > env > data/startup.conf > безпечні дефолти.
_ENV_RR_ENABLE_BROWSER="${RR_ENABLE_BROWSER+1}"
_ENV_RR_INSTALL_CHROMIUM="${RR_INSTALL_CHROMIUM+1}"
_ENV_RR_ENABLE_NUCLEI="${RR_ENABLE_NUCLEI+1}"
_ENV_RR_ENABLE_HTTPX="${RR_ENABLE_HTTPX+1}"
_ENV_RR_ENABLE_GVM="${RR_ENABLE_GVM+1}"
_ENV_RR_ROUTE_VIA_TOR="${RR_ROUTE_VIA_TOR+1}"
_ENV_RR_ENABLE_OLLAMA="${RR_ENABLE_OLLAMA+1}"
_ENV_RR_ENABLE_MSFDB="${RR_ENABLE_MSFDB+1}"
_ENV_RR_ENABLE_AGENTS_ENV="${RR_ENABLE_AGENTS_ENV+1}"

STARTUP_CONF="${RR_STARTUP_CONF:-$ROOT_DIR/data/startup.conf}"
FIRST_RUN=0
if [ ! -f "$STARTUP_CONF" ]; then
  FIRST_RUN=1
fi

_load_startup_conf() {
  [ -r "$STARTUP_CONF" ] || return 0
  local key val
  while IFS='=' read -r key val; do
    key="$(printf '%s' "$key" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    val="$(printf '%s' "$val" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    case "$key" in
      ''|\#*) continue ;;
      RR_ENABLE_BROWSER)     if [ -z "$_ENV_RR_ENABLE_BROWSER" ] && [ "${RR_SKIP_BROWSER:-0}" != "1" ]; then RR_ENABLE_BROWSER="$val"; fi ;;
      RR_INSTALL_CHROMIUM)   if [ -z "$_ENV_RR_INSTALL_CHROMIUM" ]; then RR_INSTALL_CHROMIUM="$val"; fi ;;
      RR_ENABLE_NUCLEI)      if [ -z "$_ENV_RR_ENABLE_NUCLEI" ]; then RR_ENABLE_NUCLEI="$val"; fi ;;
      RR_ENABLE_HTTPX)       if [ -z "$_ENV_RR_ENABLE_HTTPX" ]; then RR_ENABLE_HTTPX="$val"; fi ;;
      RR_ENABLE_GVM)         if [ -z "$_ENV_RR_ENABLE_GVM" ] && [ "${RR_SKIP_GVM:-0}" != "1" ]; then RR_ENABLE_GVM="$val"; fi ;;
      RR_ROUTE_VIA_TOR)      if [ -z "$_ENV_RR_ROUTE_VIA_TOR" ] && [ -z "${ROUTE_ADDRESS:-}" ]; then RR_ROUTE_VIA_TOR="$val"; fi ;;
      RR_ENABLE_OLLAMA)      if [ -z "$_ENV_RR_ENABLE_OLLAMA" ]; then RR_ENABLE_OLLAMA="$val"; fi ;;
      RR_ENABLE_MSFDB)       if [ -z "$_ENV_RR_ENABLE_MSFDB" ]; then RR_ENABLE_MSFDB="$val"; fi ;;
      RR_ENABLE_AGENTS_ENV)  if [ -z "$_ENV_RR_ENABLE_AGENTS_ENV" ]; then RR_ENABLE_AGENTS_ENV="$val"; fi ;;
    esac
  done < "$STARTUP_CONF"
}

_save_startup_conf() {
  mkdir -p "$(dirname "$STARTUP_CONF")"
  cat >"$STARTUP_CONF" <<EOF
# Профіль опціональних залежностей Request-Rider (створено start.sh)
# Керування: ./start.sh --deps | ./start.sh --install <comp> | ./start.sh --enable/--disable <comp>
RR_ENABLE_BROWSER=${RR_ENABLE_BROWSER:-1}
RR_INSTALL_CHROMIUM=${RR_INSTALL_CHROMIUM:-0}
RR_ENABLE_NUCLEI=${RR_ENABLE_NUCLEI:-0}
RR_ENABLE_HTTPX=${RR_ENABLE_HTTPX:-1}
RR_ENABLE_GVM=${RR_ENABLE_GVM:-0}
RR_ROUTE_VIA_TOR=${RR_ROUTE_VIA_TOR:-0}
RR_ENABLE_OLLAMA=${RR_ENABLE_OLLAMA:-0}
RR_ENABLE_MSFDB=${RR_ENABLE_MSFDB:-0}
RR_ENABLE_AGENTS_ENV=${RR_ENABLE_AGENTS_ENV:-1}
EOF
}

_load_startup_conf

# Перемикачі опціональних / важких компонентів (можна перекрити через env,
# зберегти в data/startup.conf або вибрати в інтерактивному майстрі).
if [ "${RR_SKIP_BROWSER:-0}" = "1" ]; then
  export RR_ENABLE_BROWSER="${RR_ENABLE_BROWSER:-0}"
else
  export RR_ENABLE_BROWSER="${RR_ENABLE_BROWSER:-1}"
fi
export RR_INSTALL_CHROMIUM="${RR_INSTALL_CHROMIUM:-0}"
# Nuclei: за замовчуванням увімкнений, якщо вже встановлений у системі або bin/nuclei;
# на чистій машині за замовчуванням вимкнений (користувач вирішує у майстрі чи ставити).
if [ -z "${RR_ENABLE_NUCLEI:-}" ]; then
  if { [ -n "${RR_NUCLEI_BINARY:-}" ] && [ -x "${RR_NUCLEI_BINARY}" ]; } \
     || [ -x "$ROOT_DIR/bin/nuclei" ] \
     || command -v nuclei >/dev/null 2>&1; then
    RR_ENABLE_NUCLEI=1
  else
    RR_ENABLE_NUCLEI=0
  fi
fi
export RR_ENABLE_NUCLEI
export RR_ENABLE_HTTPX="${RR_ENABLE_HTTPX:-1}"
if [ "${RR_SKIP_GVM:-0}" = "1" ]; then
  export RR_ENABLE_GVM=0
else
  export RR_ENABLE_GVM="${RR_ENABLE_GVM:-0}"
fi
if [ -n "${ROUTE_ADDRESS:-}" ]; then
  export RR_ROUTE_VIA_TOR="${RR_ROUTE_VIA_TOR:-1}"
else
  export RR_ROUTE_VIA_TOR="${RR_ROUTE_VIA_TOR:-0}"
fi
export RR_ENABLE_OLLAMA="${RR_ENABLE_OLLAMA:-0}"
export RR_ENABLE_MSFDB="${RR_ENABLE_MSFDB:-0}"
export RR_ENABLE_AGENTS_ENV="${RR_ENABLE_AGENTS_ENV:-1}"

# Явні прапорці дозволу на встановлення відсутніх системних пакетів/бінарників
# (вмикаються підтвердженням у майстрі або командою ./start.sh --install <comp>).
export RR_INSTALL_NUCLEI="${RR_INSTALL_NUCLEI:-0}"
export RR_INSTALL_GVM="${RR_INSTALL_GVM:-0}"
export RR_INSTALL_TOR="${RR_INSTALL_TOR:-0}"
export RR_INSTALL_OLLAMA="${RR_INSTALL_OLLAMA:-0}"
export RR_INSTALL_MSFDB="${RR_INSTALL_MSFDB:-0}"

# Порти. Типові значення незмінні, але змінні потрібні: :8000/:8081 часто
# зайняті іншим стендом, і тоді весь успішний старт падає на "address
# already in use" замість того, щоб піднятися на вільному порту.
export RUNSERVER_PORT="${RUNSERVER_PORT:-8000}"
export ENGINE_PORT="${ENGINE_PORT:-8081}"
export PROXY_PORT="${PROXY_PORT:-8080}"
export WORKER_PORT="${WORKER_PORT:-8090}"
export POSTGRES_PORT="${POSTGRES_PORT:-55433}"
export REDIS_PORT="${REDIS_PORT:-6379}"
export SOCKS_PORT="${SOCKS_PORT:-9050}"
export OLLAMA_PORT="${OLLAMA_PORT:-11434}"

export ENGINE_URL="${ENGINE_URL:-http://127.0.0.1:$ENGINE_PORT}"
export PASSIVE_PROXY_URL="${PASSIVE_PROXY_URL:-http://127.0.0.1:$PROXY_PORT}"
export BROWSER_WORKER_URL="${BROWSER_WORKER_URL:-http://127.0.0.1:$WORKER_PORT}"

export CA_DIR="${CA_DIR:-$ROOT_DIR/data/ca}"

# Дзеркала Go-модулів, через які крок 02 спробує завантажити залежності.
# Спершу йде те, що налаштовано в машині, далі відомі публічні: так
# сусідній стенд із власним проксі не зачіпається, а стандартний запас
# працює без ручного налаштування. Пробується по черзі, поки не
# спрацює хоч одне; див. пояснення в `ensure_go`.
# Третє дзеркало додане 2026-10-03 за виміром, а не за припущенням: на цій
# машині **кожен** `.zip` з `proxy.golang.org` доходить до редиректа на
# `storage.googleapis.com` і повертає 403 — перевірено і для
# `klauspost/compress@v1.18.2`, тобто це
# не «важкий модуль», а весь zip-шлях проксі.
# `goproxy.cn` не рятує: `dial tcp: lookup goproxy.cn: server misbehaving`.
# `goproxy.io` теж 403. `proxy.golang.com.cn` на ті самі об'єкти віддає 200.
#
# GOSUMDB не змінюється (див. нижче): вміст модулів і далі перевіряється
# контрольними сумами, тож додається дзеркало, а не довіра.
export GOPROXY_MIRRORS="${GOPROXY_MIRRORS:-https://proxy.golang.org,direct https://goproxy.cn,direct https://proxy.golang.com.cn,direct}"

# PostgreSQL — єдина база застосунку. `web/core/settings.py` вимагає
# POSTGRES_HOST (або DATABASE_URL) вже на імпорті настроїв, тому значення
# треба задати до будь-якої команди Django. Пароля немає: локальний кластер
# слухає лише 127.0.0.1 з trust-автентифікацією.
export POSTGRES_HOST="${POSTGRES_HOST:-127.0.0.1}"
export POSTGRES_USER="${POSTGRES_USER:-$(id -un)}"
export POSTGRES_DB="${POSTGRES_DB:-requestrider}"
export POSTGRES_TEST_TEMPLATE="${POSTGRES_TEST_TEMPLATE:-requestrider_utf8_tmpl}"

# OpenVAS / GVM (опціональний зовнішній сканер через gvmd GMP)
export GVM_SOCKET="${GVM_SOCKET:-/run/gvmd/gvmd.sock}"
export GVM_HOST="${GVM_HOST:-}"
export GVM_PORT="${GVM_PORT:-9390}"
export GVM_USER="${GVM_USER:-admin}"
export GVM_PASSWORD="${GVM_PASSWORD:-}"
export GVM_WEB_URL="${GVM_WEB_URL:-https://127.0.0.1:9392}"

# SECRET_KEY підписує session-cookie та CSRF-токени. Якщо змінну не задати,
# `web/core/settings.py` згенерує ключ і збереже його в `data/run/secret_key`
# (каталог у .gitignore), тож він переживає перезапуск і не потрапляє в git.
# Задавай RR_SECRET_KEY, якщо ключ тримаєш поза репозиторієм.
# RR_DEBUG лишається 0: з DEBUG=1 будь-який невідомий шлях друкує всю карту
# маршрутів (73 імені, `admin/` включно) у відповіді 404.
export RR_DEBUG="${RR_DEBUG:-0}"

# Redis — єдиний брокер (див. README «Automation / Workflows»).
export CELERY_BROKER_URL="${CELERY_BROKER_URL:-redis://127.0.0.1:$REDIS_PORT/0}"
export ENGINE_BROKER_URL="${ENGINE_BROKER_URL:-$CELERY_BROKER_URL}"

# Права запуску. Визначається тут, а викликається нижче — після
# власного визначення, але ДО першого запису на диск.
#
# Саме до генерації `data/run/broker_key`, бо вона першою пише на диск.
# Якби гвард стояв після неї, то на зламаному стенді (`data/` від root)
# звичайний запуск упав би на `mkdir -p` з `Permission denied`, і
# оператор бачив би помилку системи, а не пояснення скрипта.
# Виміряно 2026-10-11 на цій машині.
run_startup_privilege_guard() {
  drop_root_privileges "$@"
  check_no_root_owned_leftovers
}

# Внутрішніх HTTP-поверхонь (движок :8081, воркер :8090) більше не захищає
# спільний секрет: `RR_INTERNAL_API_KEY` / `X-RequestRider-Internal-Key` видалені
# наскрізь, ключ не генерується і не перевіряється. Причина — виміряний дефект:
# двигун, піднятий до сесії, жив на `/health` (endpoint за проектом без ключа), а
# `ensure_engine()` приймав його за свій і друкував «engine вже працює». Далі
# Django надсилав ключ своєї інсталяції, рушій порівнював його зі своїм
#_boot-time_ значенням і віддавав 403 FORBIDDEN_ORIGIN на кожен внутрішній
# виклик: стек працював наполовину, а рядок стану казав UP.
#
# Мережева межа не змінюється і не видаляється: движок і воркер і далі
# відмовляють binds на не-loopback адресу, а `Host` перевіряється на loopback
# (DNS-rebinding) — це не ключ, це географія процесу.

# Екзекутор графа workflow. Типовим є **процесний** runtime — це те, що
# README називає стандартом для локального запуску, і те, на якому написано
# весь тестовий набір. Тому обидва прапорці за замовчуванням вимкнені.
#
# Це не косметика. З прапорцями `=1` Django-тести йдуть брокерним шляхом,
# де publish відбувається в процесі, а результат приходить в інший
# (`consume_engine_results`), тож вузол отримує
# `EngineTaskDeferred: engine task ... is running outside the graph worker`.
# Виміряно 2026-09-29: 463 тести, 58 errors і 3 failures з прапорцями
# проти тих самих 463, що дають `OK (skipped=1)` без них.
export WORKFLOW_CELERY_ENABLED="${WORKFLOW_CELERY_ENABLED:-0}"
export WORKFLOW_ENGINE_BROKER_ENABLED="${WORKFLOW_ENGINE_BROKER_ENABLED:-0}"

# Брокерний шлях тягне за собою Celery worker і споживача результатів.
# Якщо прапорці вимкнені, ці процеси не піднімаються: worker, який не
# споживає жодного workflow, — це «живий мусор», а не «повністю
# автоматичний запуск».
_broker_path_enabled() {
  case "$(printf '%s' "${WORKFLOW_CELERY_ENABLED}${WORKFLOW_ENGINE_BROKER_ENABLED}" | tr 'A-Z' 'a-z')" in
    *1*|*true*|*yes*|*on*) return 0 ;;
  esac
  return 1
}

WEB_DIR="$ROOT_DIR/web"
WORKER_DIR="$ROOT_DIR/browser-worker"
ENGINE_DIR="$ROOT_DIR/engine"
BIN_DIR="$ROOT_DIR/bin"
# Один шлях до бінарника, а не два рядки з нього: `ensure_engine` і
# `build_engine_binary` мають говорити про той самий файл, інакше
# перевірка «вихідники новіші» дивилася б на один шлях, а запускали б з
# іншого.
ENGINE_BINARY="$BIN_DIR/engine"
VENV_DIR="$WEB_DIR/.venv"
WORKER_VENV_DIR="$WORKER_DIR/.venv"
DATA_DIR="$ROOT_DIR/data"
LOG_DIR="$DATA_DIR/logs"
PGDATA="$DATA_DIR/pg"
REDIS_DIR="$DATA_DIR/redis"

# Файл стану стеку. Тут, а не в data/logs, бо журнали читає людина, а цей
# файл читає скрипт; і не в data/run, бо там unix-сокети PostgreSQL, який
# скрипт створює з chmod 777.
STATE_FILE="$DATA_DIR/stack.state"

# Тримаємо PID'и того, що підняли самі. Те, що вже працювало до нас, не
# чіпаємо ні в trap, ні деінде: чужий стенд — не наша справа.
STARTED_PIDS=()
STARTED_NAMES=()

# ───────────────────────────── Оформлення ───────────────────────────

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_DIM=$'\033[2m'; C_OK=$'\033[32m'; C_WARN=$'\033[33m'
  C_ERR=$'\033[31m'; C_STEP=$'\033[36m'; C_OFF=$'\033[0m'
  C_LOGO_G=$'\033[38;2;67;217;163m'
  C_LOGO_GB=$'\033[38;2;160;255;220m'
  C_LOGO_P=$'\033[38;2;169;112;255m'
  C_LOGO_PB=$'\033[38;2;230;200;255m'
else
  C_DIM=''; C_OK=''; C_WARN=''; C_ERR=''; C_STEP=''; C_OFF=''
  C_LOGO_G=''; C_LOGO_GB=''; C_LOGO_P=''; C_LOGO_PB=''
fi

STEP_NO=0
step()  { STEP_NO=$((STEP_NO + 1)); printf '\n%s[%02d] %s%s\n' "$C_STEP" "$STEP_NO" "$1" "$C_OFF"; }
info()  { printf '      %s\n' "$1"; }
ok()    { printf '      %s✓%s %s\n' "$C_OK" "$C_OFF" "$1"; }
skip()  { printf '      %s· %s%s\n' "$C_DIM" "$1" "$C_OFF"; }
warn()  { printf '      %s! %s%s\n' "$C_WARN" "$1" "$C_OFF"; }
die()   { printf '\n%s✗ %s%s\n\n' "$C_ERR" "$1" "$C_OFF" >&2; exit 1; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

_find_ollama_bin() {
  if have_cmd ollama; then
    command -v ollama
  elif [ -x "$HOME/.local/bin/ollama" ]; then
    printf '%s\n' "$HOME/.local/bin/ollama"
  else
    return 1
  fi
}

_install_optional_apt_pkg() {
  local label="$1"
  shift
  if ! have_cmd apt-get; then
    warn "$label: apt-get недоступний на цій ОС — встановіть вручну: $*"
    return 1
  fi
  if [ -n "${SUDO:-}" ] && ! sudo -n true 2>/dev/null; then
    if [ -t 0 ]; then
      info "$label: потрібен пароль sudo для встановлення пакетів: $*"
    else
      warn "$label: без root неможливо встановити ($*). Виконайте вручну: sudo apt-get install -y $*"
      return 1
    fi
  fi
  info "$label: встановлюємо пакети через apt-get ($*)..."
  $SUDO apt-get update -qq || return 1
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "$@" || return 1
  return 0
}

# `sudo` тільки коли ми не root. Один раз, щоб не перепитувати на кожному
# кроці: якщо пароль не введено, перший же виклик зупинить скрипт.
SUDO=''
if [ "$(id -u)" -ne 0 ]; then
  if have_cmd sudo; then
    SUDO='sudo'
  else
    die 'Потрібен root або sudo для встановлення системних пакетів.'
  fi
fi

# ────────────────────────── Права запуску: не root ──────────────────────────
#
# `sudo ./start.sh` ламає стенд, і це виміряно 2026-10-11 на цій машині.
# Причина одна: скрипт створює свої артефакти від того, хто його запустив,
# а `sudo` робить цим «хто» root. Виміряні наслідки:
#
#   * `web/.venv` і `browser-worker/.venv` виходять `root:root 0700`, і
#     наступний звичайний запуск не може навіть прочитати
#     `web/.venv/bin/python` — `Permission denied`;
#   * `data/` — те саме, а в ньому кластер PostgreSQL, журнали й файл
#     стану, з яким працює `--stop`;
#   * Firefox з `PLAYWRIGHT_BROWSERS_PATH=$HOME/.cache/ms-playwright`
#     їде в `/root/.cache/ms-playwright`, недоступний звичайному
#     користувачу;
#   * сам Firefox під root не піднімається: `firefox_launch_ok` повертає
#     `TargetClosedError: Target page, context or browser has been
#     closed`. Той самий браузер v1490 і той самий Playwright 1.55.0
#     запускаються без помилки від звичайного користувача на цій самій
#     машині (`LAUNCH_OK`), тож справа не в збірці і не в системних
#     бібліотеках, а в тому, від кого її запущено.
#
# Тому скрипт сам знижує права до того, хто його викликав, і перезапускається
# від нього. Права, потрібні для `apt-get` і для CA в системних коренях, не
# втрачаються: `SUDO` вище працює як і раніше, це вже зроблено.

# Користувач, від імені якого має жити стенд. `SUDO_USER` — той, хто
# викликав `sudo`; коли його немає (root-сесія без sudo), власник
# репозиторію: стенд живе в його каталозі, і жоден інший не є «тим
# користувачем» правильніше.
resolve_stack_user() {
  local candidate="${SUDO_USER:-}"

  if [ -z "$candidate" ] || [ "$candidate" = "$(id -un)" ]; then
    candidate="$(stat -c '%U' "$ROOT_DIR" 2>/dev/null || true)"
  fi

  # Порожньо або root — немає кого понизити до. Перевіряємо, що користувач
  # реально існує: `SUDO_USER` може бути stale, і тоді `setpriv` упав би з
  # `invalid user`, тобто стенд не піднявся б з помилкою в один рядок.
  [ -n "$candidate" ] && [ "$candidate" != "root" ] || return 1
  id -u "$candidate" >/dev/null 2>&1 || return 1

  printf '%s\n' "$candidate"
}

# Права, які залишив на артефактах скрипта попередній запуск від root.
#
# Перелік закритий: тільки ті шляхи, які створює сам скрипт. Усе інше в
# репозиторії — не наша справа («Границя моєї роботи» в AGENTS.md).
#
# Кеш браузерів не `chown`, а переносимо: `/root/.cache/ms-playwright` —
# це 96 MiB, і перекачавання з CDN знову того ж самого браузера займе
# хвилини без жодної користі для оператора. Якщо в користувача вже є
# власний кеш, root-івський просто лишається як є.
reclaim_root_owned_paths() {
  local target="$1"
  local browsers_root="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
  local target_home path

  target_home="$(getent passwd "$target" 2>/dev/null | cut -d: -f6 || true)"

  if [ -n "$target_home" ] && [ "$browsers_root" != "$target_home/.cache/ms-playwright" ] \
      && [ -d "$browsers_root" ] && [ ! -d "$target_home/.cache/ms-playwright" ]; then
    mkdir -p "$target_home/.cache" 2>/dev/null || true
    if mv "$browsers_root" "$target_home/.cache/ms-playwright" 2>/dev/null; then
      info "кеш браузерів перенесено з $browsers_root у $target_home/.cache/ms-playwright"
    else
      warn "кеш браузерів лишився в $browsers_root — браузер буде завантажено знову"
    fi
  fi

  for path in "$DATA_DIR" "$VENV_DIR" "$WORKER_VENV_DIR" "$BIN_DIR"; do
    [ -e "$path" ] || continue
    [ "$(stat -c '%U' "$path" 2>/dev/null || true)" = "root" ] || continue
    if chown -R "$target" "$path" 2>/dev/null; then
      info "права повернуто до $target: $path"
    else
      warn "не вдалося повернути права на $path — стенд може не піднятися"
    fi
  done
}

# Знизити права й перезапустити скрипт від звичайного користувача.
#
# `exec` — не підсилення: процес замінюється цілком, тому `trap`и,
# змінні й аргументи нижче виконуються вже від потрібного користувача,
# а не від root. Повторного входу в цю функцію не буде: після `setpriv`
# `id -u` уже не нуль.
drop_root_privileges() {
  [ "$(id -u)" -eq 0 ] || return 0

  local target
  if ! target="$(resolve_stack_user)"; then
    die 'запуск від root, але немає звичайного користувача, від якого продовжити.
    Запускайте без sudo: ./start.sh   (sudo всередині скрипт використовує сам)'
  fi

  reclaim_root_owned_paths "$target"

  local target_home
  target_home="$(getent passwd "$target" 2>/dev/null | cut -d: -f6 || true)"
  if [ -z "$target_home" ]; then
    die "не вдалося визначити домашній каталог користувача $target"
  fi

  info "запуск від root — продовжуємо від користувача $target"
  warn 'запускайте без sudo: ./start.sh   (sudo всередині скрипт використовує сам)'

  # `HOME` обовʼязково: інакше `PLAYWRIGHT_BROWSERS_PATH` залишився б
  # у `/root/.cache`, недоступному для $target. Решта оточення зберігається:
  # знижуємо права, а не переписуємо середовище.
  export HOME="$target_home"
  exec setpriv --reuid="$target" --regid="$target" --init-groups -- \
    env HOME="$target_home" \
    "$SELF_PATH" "$@"
}

# Каталоги, які залишилися від попереднього `sudo ./start.sh`.
#
# Гвард вище виправляє їх, але тільки коли сам скрипт запущено від root.
# Після того, як оператор перейде на `./start.sh` без sudo, права вже
# root, і звичайний запуск падає на першому ж `mkdir -p` з невнятним
# `Permission denied` — без жодної підказки, що робити.
#
# Виклик робить `run_startup_privilege_guard` вище — до генерації
# ключа брокера, бо вона першою пише на диск.
check_no_root_owned_leftovers() {
  [ "$(id -u)" -eq 0 ] && return 0

  local path blocked=0
  for path in "$DATA_DIR" "$VENV_DIR" "$WORKER_VENV_DIR" "$BIN_DIR"; do
    [ -e "$path" ] || continue
    [ "$(stat -c '%U' "$path" 2>/dev/null || true)" = "root" ] || continue
    blocked=1
  done

  [ "$blocked" -eq 0 ] && return 0

  die "каталоги стенду належать root — це наслідок попереднього 'sudo ./start.sh'.

    Виправте один раз:
      sudo ./start.sh --status
    Скрипт сам знизить права до $USER і продовжить. Після цього запускайте
    без sudo: ./start.sh"
}

# Виклик — тут, після визначень, але ДО генерації ключа брокера:
# `run_startup_privilege_guard` вище викликає обидві функції, які
# визначені нижче, тому сам виклик мусить стояти після них.
run_startup_privilege_guard "$@"

# Спільний ключ підпису конвертів брокера (Django <-> Go engine).
#
# Навіщо: брокер не має автентифікації — будь-який локальний процес може покласти
# у чергу коректний за формою конверт з чужим task_id, і він буде виконаний
# (задача) або просуне чужий workflow (результат). Підпис HMAC-SHA256 у полі `sig`
# доводить, хто написав конверт. Без ключа обидва боки працюють у режимі
# сумісності (нічого не підписується і не перевіряється) — з гучним попередженням
# у журналі, а не мовчки.
#
# Ключ генерується один раз на інсталяцію і лежить поруч із ключем підпису сесій
# (data/run/, 0600). Зовнішнє значення через оточення має пріоритет — так ключ
# переживає перевстановлення дерева і так його задають у docker-compose.
#
# Блок стоїть після гварда прав: він створює `data/run/`, тобто є
# першим записом у каталозі, який має належати звичайному користувачу.
if [ -z "${RR_ENGINE_BROKER_KEY:-}" ]; then
  _broker_key_file="$ROOT_DIR/data/run/broker_key"
  _broker_key_dir="$(dirname "$_broker_key_file")"
  mkdir -p "$_broker_key_dir"
  chmod 700 "$_broker_key_dir" 2>/dev/null || true
  if [ -f "$_broker_key_file" ]; then
    chmod 600 "$_broker_key_file" 2>/dev/null || true
    RR_ENGINE_BROKER_KEY="$(tr -d '[:space:]' <"$_broker_key_file" 2>/dev/null || true)"
  fi
  if ! printf '%s' "${RR_ENGINE_BROKER_KEY:-}" | grep -Eq '^[0-9a-fA-F]{32,}$'; then
    RR_ENGINE_BROKER_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))' 2>/dev/null || openssl rand -hex 32 2>/dev/null || "")"
    if [ -n "$RR_ENGINE_BROKER_KEY" ]; then
      printf '%s' "$RR_ENGINE_BROKER_KEY" >"$_broker_key_file"
      chmod 600 "$_broker_key_file" 2>/dev/null || true
    fi
  fi
  export RR_ENGINE_BROKER_KEY
fi

# ────────────────────────── Перевірки стану ─────────────────────────

# Порт зайнятий будь-ким — і нашою попередньою копією, і чужим процесом.
# Різниця не вгадується з порту, тому далі ми перевіряємо health-ендпоїнт.
port_open() { "$1" 2>/dev/null | grep -q .; }

http_ok() { curl -fsS --max-time 3 "$1" >/dev/null 2>&1; }

wait_for() {
  # wait_for <опис> <промпт-команда> [секунд]
  local what="$1" probe="$2" timeout="${3:-60}" waited=0
  while [ "$waited" -lt "$timeout" ]; do
    if eval "$probe" >/dev/null 2>&1; then return 0; fi
    sleep 1
    waited=$((waited + 1))
  done
  return 1
}

register_pid() {
  STARTED_PIDS+=("$1")
  STARTED_NAMES+=("$2")
  # Одночасно записуємо процес у файл стану: `Ctrl+C` гасить його через
  # trap, але термінал може закритися раніше, і тоді наступний запуск
  # не матиме жодного способу дізнатися, що engine — наш.
  state_record "$2" "$1"
}

# ───────────────────────── Файл стану стеку ───────────────────────────
#
# Рядок: `<ім'я> <pid> <starttime> <командний рядок>`.
#
# `starttime` — це те, що робить запис доказом, а не припущенням. PID
# перероблюється: 32768 живих процесів означає, що той самий номер
# щезав значно раніше, ніж помер процес, який ми записали. Порівняння
# з `comm` допомагає, але `comm` у `/proc/pid/stat` обрізається до 15
# символів, тому `python3.12` і `python3.11` дають однаковий рядок.
# `starttime` відрізняється завжди, коли відрізняється процес.

# Поле 22 у /proc/<pid>/stat — starttime. Щоб не зламатися на процесі,
# чиє comm містить пробіли або дужки, спершу відкидаємо префікс до
# останньої `) `, після чого starttime стає двадцятим полем.
_proc_starttime() {
  local stat
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  [ -n "$stat" ] || return 1
  stat="${stat##*) }"
  awk '{ print $20 }' <<<"$stat"
}

_proc_cmdline() {
  tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null | sed 's/ *$//'
}

# PID із pid-файлу. PostgreSQL, Redis і Tor демонізуються самі, тому
# `register_pid $!` для них не дає нічого: `$!` — це PID того, хто вже
# вийшов. Перший рядок pid-файлу — це справжній PID демона.
_pidfile_pid() {
  [ -s "$1" ] || return 1
  local pid
  read -r pid <"$1" || return 1
  case "$pid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s' "$pid"
}

# state_record <ім'я> <pid> — додати або оновити запис.
state_record() {
  local name="$1" pid="$2" stime cmdline tmp
  stime="$(_proc_starttime "$pid")" || return 0
  cmdline="$(_proc_cmdline "$pid")"

  mkdir -p "$(dirname "$STATE_FILE")"
  tmp="$(mktemp "$STATE_FILE.XXXXXX")" || return 0
  if [ -f "$STATE_FILE" ]; then
    # Перезапис рядка з тим самим іменем, а не додавання: сервіс, який
    # перезапустили, має один запис, інакше `--stop` гасив би PID-и
    # двох поколінь, з яких один уже не наш.
    grep -v "^$name[[:space:]]" "$STATE_FILE" >"$tmp" 2>/dev/null || true
  fi
  # Порядок рядків = порядок появи, тому `--stop` читає файл у зворотному
  # порядку і гасить залежні процеси раніше тих, від яких вони залежать.
  printf '%s %s %s %s\n' "$name" "$pid" "$stime" "$cmdline" >>"$tmp"
  mv -f "$tmp" "$STATE_FILE"
}

# state_forget <ім'я> — запис більше неактуальний (процес зупинено або
# помер сам).
state_forget() {
  [ -f "$STATE_FILE" ] || return 0
  local tmp
  tmp="$(mktemp "$STATE_FILE.XXXXXX")" || return 0
  grep -v "^$1[[:space:]]" "$STATE_FILE" >"$tmp" 2>/dev/null || true
  mv -f "$tmp" "$STATE_FILE"
}

# ───────────────────────────── Крок 0 ───────────────────────────────

print_ascii_logo() {
  local animate="${1:-1}"
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ] && [ "$animate" -eq 1 ]; then
    printf '\033[?25l'
    # Кадр 1: контур шестикутника
    cat << "EOF"
[0m        [38;2;38;116;95m⡀[0m
[0m     [38;2;38;117;95m⢀[38;2;50;164;127m⣤[38;2;57;184;140m⣾[38;2;57;183;139m⣿[38;2;51;166;128m⣦[38;2;44;140;110m⡀[0m
[0m   [38;2;44;139;110m⢀[38;2;51;164;127m⣴[38;2;56;181;138m⣿[38;2;56;183;139m⣿[38;2;52;166;128m⠿[38;2;49;156;121m⠿[38;2;55;178;136m⣿[38;2;57;184;141m⣿[38;2;52;168;130m⣶[38;2;43;137;109m⣀[0m
[0m [38;2;42;132;106m⣠[38;2;55;179;137m⣴[38;2;59;193;146m⣿[38;2;55;178;136m⣿[38;2;50;161;124m⠟[38;2;41;126;101m⠁[0m   [38;2;50;157;123m⠛[38;2;56;179;137m⢿[38;2;60;197;149m⣿[38;2;55;178;136m⣧[38;2;48;152;119m⣄[0m
[38;2;50;162;125m⣼[38;2;60;194;147m⣿[38;2;56;183;140m⡿[38;2;49;157;122m⠋[38;2;38;117;95m⠁[0m       [38;2;45;143;112m⠙[38;2;53;172;132m⢿[38;2;60;194;147m⣿[38;2;52;168;130m⣷[0m         [38;2;49;156;121m⣴[38;2;61;198;150m⣶[38;2;60;194;148m⣶[38;2;59;192;145m⣶[38;2;54;175;134m⣶[0m
[38;2;54;174;133m⣿[38;2;54;176;135m⣿[0m            [38;2;51;163;126m⢻[38;2;57;183;140m⣿[0m         [38;2;50;160;124m⣿[38;2;60;193;147m⣿[38;2;52;167;129m⠟[38;2;55;177;135m⠛[38;2;53;171;131m⢿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m            [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m            [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;39;121;97m⢀[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m  [38;2;106;74;165m⢰[0m         [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;153m⣿[38;2;58;186;142m⣶[38;2;57;183;140m⣶[38;2;58;189;143m⣾[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m            [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;152m⣿[38;2;53;171;132m⠿[38;2;55;175;134m⢿[38;2;62;203;153m⣿[0m
[38;2;54;174;133m⣿[38;2;53;171;131m⣿[0m            [38;2;51;161;125m⣸[38;2;57;182;138m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;53;170;131m⢿[0m
[38;2;52;168;130m⢻[38;2;61;199;150m⣿[38;2;53;172;132m⣷[38;2;46;144;113m⣄[0m        [38;2;41;128;102m⣠[38;2;52;165;128m⣼[38;2;61;198;149m⣿[38;2;54;172;132m⡿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;43;132;106m⠈[0m
[0m [38;2;49;158;122m⠙[38;2;53;171;131m⢿[38;2;60;195;148m⣿[38;2;55;176;135m⣷[38;2;51;162;125m⣄[0m    [38;2;46;144;114m⣠[38;2;54;174;133m⣶[38;2;59;193;146m⣿[38;2;56;182;138m⡿[38;2;49;160;124m⠛[38;2;38;118;95m⠁[0m         [38;2;44;137;109m⠙[38;2;48;150;118m⠋[0m
[0m   [38;2;41;129;103m⠉[38;2;53;173;132m⠿[38;2;57;186;142m⣿[38;2;56;182;139m⣿[38;2;47;148;116m⣦[38;2;49;157;122m⣠[38;2;56;184;140m⣾[38;2;58;189;144m⣿[38;2;54;174;133m⡿[38;2;44;138;108m⠋[0m
[0m     [38;2;47;150;118m⠈[38;2;52;169;130m⠻[38;2;58;188;143m⣿[38;2;60;197;149m⣿[38;2;56;180;138m⠟[38;2;43;136;107m⠋[0m
[0m       [38;2;38;115;93m⠈[38;2;39;120;97m⠁[0m
EOF
    sleep 0.06
    printf '\033[16A\033[0J'

    # Кадр 2: спалах фіолетової галочки
    cat << "EOF"
[0m        [38;2;38;116;95m⡀[0m
[0m     [38;2;38;117;95m⢀[38;2;50;164;127m⣤[38;2;57;184;140m⣾[38;2;57;183;139m⣿[38;2;51;166;128m⣦[38;2;44;140;110m⡀[0m
[0m   [38;2;44;139;110m⢀[38;2;51;164;127m⣴[38;2;56;181;138m⣿[38;2;56;183;139m⣿[38;2;52;166;128m⠿[38;2;49;156;121m⠿[38;2;55;178;136m⣿[38;2;57;184;141m⣿[38;2;52;168;130m⣶[38;2;43;137;109m⣀[0m
[0m [38;2;42;132;106m⣠[38;2;55;179;137m⣴[38;2;59;193;146m⣿[38;2;55;178;136m⣿[38;2;50;161;124m⠟[38;2;41;126;101m⠁[0m   [38;2;50;157;123m⠛[38;2;56;179;137m⢿[38;2;60;197;149m⣿[38;2;55;178;136m⣧[38;2;48;152;119m⣄[0m
[38;2;50;162;125m⣼[38;2;60;194;147m⣿[38;2;56;183;140m⡿[38;2;49;157;122m⠋[38;2;38;117;95m⠁[0m       [38;2;45;143;112m⠙[38;2;53;172;132m⢿[38;2;60;194;147m⣿[38;2;52;168;130m⣷[0m         [38;2;49;156;121m⣴[38;2;61;198;150m⣶[38;2;60;194;148m⣶[38;2;59;192;145m⣶[38;2;54;175;134m⣶[0m
[38;2;54;174;133m⣿[38;2;54;176;135m⣿[0m        [38;2;230;200;255m⢀⣄[0m  [38;2;51;163;126m⢻[38;2;57;183;140m⣿[0m         [38;2;50;160;124m⣿[38;2;60;193;147m⣿[38;2;52;167;129m⠟[38;2;55;177;135m⠛[38;2;53;171;131m⢿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m       [38;2;230;200;255m⢠⣿⡟[0m  [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m      [38;2;230;200;255m⢠⣿⠟[0m   [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;39;121;97m⢀[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m  [38;2;106;74;165m⢰[38;2;230;200;255m⣿⣤⣠⣿⠟[0m    [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;153m⣿[38;2;58;186;142m⣶[38;2;57;183;140m⣶[38;2;58;189;143m⣾[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m   [38;2;230;200;255m⠹⣿⣿⠏[0m     [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;152m⣿[38;2;53;171;132m⠿[38;2;55;175;134m⢿[38;2;62;203;153m⣿[0m
[38;2;54;174;133m⣿[38;2;53;171;131m⣿[0m    [38;2;230;200;255m⠙⠋[0m      [38;2;51;161;125m⣸[38;2;57;182;138m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;53;170;131m⢿[0m
[38;2;52;168;130m⢻[38;2;61;199;150m⣿[38;2;53;172;132m⣷[38;2;46;144;113m⣄[0m        [38;2;41;128;102m⣠[38;2;52;165;128m⣼[38;2;61;198;149m⣿[38;2;54;172;132m⡿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;43;132;106m⠈[0m
[0m [38;2;49;158;122m⠙[38;2;53;171;131m⢿[38;2;60;195;148m⣿[38;2;55;176;135m⣷[38;2;51;162;125m⣄[0m    [38;2;46;144;114m⣠[38;2;54;174;133m⣶[38;2;59;193;146m⣿[38;2;56;182;138m⡿[38;2;49;160;124m⠛[38;2;38;118;95m⠁[0m         [38;2;44;137;109m⠙[38;2;48;150;118m⠋[0m
[0m   [38;2;41;129;103m⠉[38;2;53;173;132m⠿[38;2;57;186;142m⣿[38;2;56;182;139m⣿[38;2;47;148;116m⣦[38;2;49;157;122m⣠[38;2;56;184;140m⣾[38;2;58;189;144m⣿[38;2;54;174;133m⡿[38;2;44;138;108m⠋[0m
[0m     [38;2;47;150;118m⠈[38;2;52;169;130m⠻[38;2;58;188;143m⣿[38;2;60;197;149m⣿[38;2;56;180;138m⠟[38;2;43;136;107m⠋[0m
[0m       [38;2;38;115;93m⠈[38;2;39;120;97m⠁[0m
EOF
    sleep 0.06
    printf '\033[16A\033[0J'

    # Кадр 3: прояв слова Request
    cat << "EOF"
[0m        [38;2;38;116;95m⡀[0m
[0m     [38;2;38;117;95m⢀[38;2;50;164;127m⣤[38;2;57;184;140m⣾[38;2;57;183;139m⣿[38;2;51;166;128m⣦[38;2;44;140;110m⡀[0m
[0m   [38;2;44;139;110m⢀[38;2;51;164;127m⣴[38;2;56;181;138m⣿[38;2;56;183;139m⣿[38;2;52;166;128m⠿[38;2;49;156;121m⠿[38;2;55;178;136m⣿[38;2;57;184;141m⣿[38;2;52;168;130m⣶[38;2;43;137;109m⣀[0m
[0m [38;2;42;132;106m⣠[38;2;55;179;137m⣴[38;2;59;193;146m⣿[38;2;55;178;136m⣿[38;2;50;161;124m⠟[38;2;41;126;101m⠁[0m   [38;2;50;157;123m⠛[38;2;56;179;137m⢿[38;2;60;197;149m⣿[38;2;55;178;136m⣧[38;2;48;152;119m⣄[0m
[38;2;50;162;125m⣼[38;2;60;194;147m⣿[38;2;56;183;140m⡿[38;2;49;157;122m⠋[38;2;38;117;95m⠁[0m       [38;2;45;143;112m⠙[38;2;53;172;132m⢿[38;2;60;194;147m⣿[38;2;52;168;130m⣷[0m         [38;2;49;156;121m⣴[38;2;61;198;150m⣶[38;2;60;194;148m⣶[38;2;59;192;145m⣶[38;2;54;175;134m⣶[38;2;160;255;220m⣄[0m                                              [38;2;160;255;220m⢰⣶⣶⣶⣶⣦⡀[0m
[38;2;54;174;133m⣿[38;2;54;176;135m⣿[0m        [38;2;126;87;195m⢀[38;2;122;84;189m⣄[0m  [38;2;51;163;126m⢻[38;2;57;183;140m⣿[0m         [38;2;50;160;124m⣿[38;2;60;193;147m⣿[38;2;52;167;129m⠟[38;2;55;177;135m⠛[38;2;53;171;131m⢿[38;2;160;255;220m⣿⡇[0m                                        [38;2;160;255;220m⣠⣄[0m   [38;2;160;255;220m⢸⣿⡟⠛⠻⣿⣧[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m       [38;2;120;83;185m⢠[38;2;142;96;218m⣿[38;2;131;89;200m⡟[0m  [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m   [38;2;160;255;220m⣿⣿[0m                                        [38;2;160;255;220m⣿⣿⡀[0m  [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⣻⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m      [38;2;129;88;198m⢠[38;2;148;99;225m⣿[38;2;135;91;207m⠟[0m   [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;39;121;97m⢀[38;2;160;255;220m⣿⡟[0m  [38;2;160;255;220m⣠⣾⣿⣿⣦[0m  [38;2;160;255;220m⢀⣴⣿⣿⣿⣿⡆[0m [38;2;160;255;220m⢸⣿⡆[0m [38;2;160;255;220m⢰⣿⡇[0m  [38;2;160;255;220m⣠⣿⣿⣿⣄[0m  [38;2;160;255;220m⣰⣿⣿⣿⡇[0m [38;2;160;255;220m⢺⣿⣿⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⣿⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m  [38;2;106;74;165m⢰[38;2;136;92;208m⣿[38;2;125;86;192m⣤[38;2;122;83;188m⣠[38;2;148;99;226m⣿[38;2;129;88;198m⠟[0m    [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;153m⣿[38;2;58;186;142m⣶[38;2;57;183;140m⣶[38;2;58;189;143m⣾[38;2;160;255;220m⣿⠃[0m  [38;2;160;255;220m⣿⣟⠉⢙⣿⡇[0m [38;2;160;255;220m⣸⣿⠋⠉⢻⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢰⣿⡟⠉⣻⣿⡀⠠⣿⣟⠉⠉⠁[0m [38;2;160;255;220m⠈⣿⣿⠋[0m  [38;2;160;255;220m⢸⣿⣷⣶⣾⣿⠇[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m   [38;2;121;83;188m⠹[38;2;151;101;229m⣿[38;2;154;103;234m⣿[38;2;131;90;202m⠏[0m     [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;152m⣿[38;2;53;171;132m⠿[38;2;55;175;134m⢿[38;2;62;203;153m⣿[38;2;160;255;220m⣇[0m  [38;2;160;255;220m⢸⣿⣿⠿⠿⠿⠇[0m [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢾⣿⣿⠿⠿⠿⠃[0m [38;2;160;255;220m⠻⣿⣿⣦⡄[0m  [38;2;160;255;220m⣿⣿[0m   [38;2;160;255;220m⢸⣿⡿⠿⣿⣿[0m
[38;2;54;174;133m⣿[38;2;53;171;131m⣿[0m    [38;2;111;78;172m⠙[38;2;129;88;198m⠋[0m      [38;2;51;161;125m⣸[38;2;57;182;138m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;53;170;131m⢿[38;2;160;255;220m⣿⡄[0m [38;2;160;255;220m⠈⣿⣿[0m     [38;2;160;255;220m⢿⣿⡀[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⣸⣿⡇[0m [38;2;160;255;220m⢸⣿⣇[0m      [38;2;160;255;220m⠈⠙⣿⣿[0m  [38;2;160;255;220m⣿⣿[0m   [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢻⣿⡆[0m
[38;2;52;168;130m⢻[38;2;61;199;150m⣿[38;2;53;172;132m⣷[38;2;46;144;113m⣄[0m        [38;2;41;128;102m⣠[38;2;52;165;128m⣼[38;2;61;198;149m⣿[38;2;54;172;132m⡿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;43;132;106m⠈[38;2;160;255;220m⣿⣷⡀[0m [38;2;160;255;220m⠻⣿⣷⣶⣿[0m  [38;2;160;255;220m⠘⣿⣿⣿⣿⣿⡇[0m [38;2;160;255;220m⠘⢿⣿⣿⣿⣿⡇[0m  [38;2;160;255;220m⢿⣿⣷⣶⣷[0m  [38;2;160;255;220m⣾⣷⣾⣿⡟[0m  [38;2;160;255;220m⠹⣿⣿⡆[0m [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⢿⣿⡄[0m
[0m [38;2;49;158;122m⠙[38;2;53;171;131m⢿[38;2;60;195;148m⣿[38;2;55;176;135m⣷[38;2;51;162;125m⣄[0m    [38;2;46;144;114m⣠[38;2;54;174;133m⣶[38;2;59;193;146m⣿[38;2;56;182;138m⡿[38;2;49;160;124m⠛[38;2;38;118;95m⠁[0m         [38;2;44;137;109m⠙[38;2;48;150;118m⠋[0m   [38;2;160;255;220m⠉⠛⠁[0m  [38;2;160;255;220m⠈⠛⠛⠋[0m   [38;2;160;255;220m⠈⠛⠋⢹⣿⡇[0m  [38;2;160;255;220m⠈⠛⠋⠈⠛⠁[0m   [38;2;160;255;220m⠉⠛⠛⠉[0m  [38;2;160;255;220m⠉⠛⠛⠋[0m    [38;2;160;255;220m⠉⠛⠁[0m [38;2;160;255;220m⠈⠋[0m   [38;2;160;255;220m⠈⠛⠁[0m
[0m   [38;2;41;129;103m⠉[38;2;53;173;132m⠿[38;2;57;186;142m⣿[38;2;56;182;139m⣿[38;2;47;148;116m⣦[38;2;49;157;122m⣠[38;2;56;184;140m⣾[38;2;58;189;144m⣿[38;2;54;174;133m⡿[38;2;44;138;108m⠋[0m                                [38;2;160;255;220m⢸⣿⡇[0m
[0m     [38;2;47;150;118m⠈[38;2;52;169;130m⠻[38;2;58;188;143m⣿[38;2;60;197;149m⣿[38;2;56;180;138m⠟[38;2;43;136;107m⠋[0m                                  [38;2;160;255;220m⢸⣿⠇[0m
[0m       [38;2;38;115;93m⠈[38;2;39;120;97m⠁[0m                                     [38;2;160;255;220m⠉[0m
EOF
    sleep 0.07
    printf '\033[16A\033[0J'

    # Кадр 4: світловий відблиск повної назви
    cat << "EOF"
[0m        [38;2;160;255;220m⡀[0m
[0m     [38;2;160;255;220m⢀⣤⣾⣿⣦⡀[0m
[0m   [38;2;160;255;220m⢀⣴⣿⣿⠿⠿⣿⣿⣶⣀[0m
[0m [38;2;160;255;220m⣠⣴⣿⣿⠟⠁[0m   [38;2;160;255;220m⠛⢿⣿⣧⣄[0m
[38;2;160;255;220m⣼⣿⡿⠋⠁[0m       [38;2;160;255;220m⠙⢿⣿⣷[0m         [38;2;160;255;220m⣴⣶⣶⣶⣶⣄[0m                                              [38;2;160;255;220m⢰⣶⣶⣶⣶⣦⡀[0m  [38;2;160;255;220m⣴⣦[0m      [38;2;160;255;220m⣴⣦[0m
[38;2;160;255;220m⣿⣿[0m        [38;2;126;87;195m⢀[38;2;122;84;189m⣄[0m  [38;2;160;255;220m⢻⣿[0m         [38;2;160;255;220m⣿⣿⠟⠛⢿⣿⡇[0m                                        [38;2;160;255;220m⣠⣄[0m   [38;2;160;255;220m⢸⣿⡟⠛⠻⣿⣧[0m  [38;2;160;255;220m⠻⡟[0m      [38;2;160;255;220m⣿⣿[0m
[38;2;160;255;220m⣿⣿[0m       [38;2;120;83;185m⢠[38;2;142;96;218m⣿[38;2;131;89;200m⡟[0m  [38;2;160;255;220m⢸⣿[0m         [38;2;160;255;220m⣿⣿[0m   [38;2;160;255;220m⣿⣿[0m                                        [38;2;160;255;220m⣿⣿⡀[0m  [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⣻⣿[0m          [38;2;160;255;220m⣿⣿[0m
[38;2;160;255;220m⣿⣿[0m      [38;2;129;88;198m⢠[38;2;148;99;225m⣿[38;2;135;91;207m⠟[0m   [38;2;160;255;220m⢸⣿[0m         [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢀⣿⡟[0m  [38;2;160;255;220m⣠⣾⣿⣿⣦[0m  [38;2;160;255;220m⢀⣴⣿⣿⣿⣿⡆[0m [38;2;160;255;220m⢸⣿⡆[0m [38;2;160;255;220m⢰⣿⡇[0m  [38;2;160;255;220m⣠⣿⣿⣿⣄[0m  [38;2;160;255;220m⣰⣿⣿⣿⡇[0m [38;2;160;255;220m⢺⣿⣿⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⣿⣷[0m  [38;2;160;255;220m⣠⣾⣿⣿⣿⣿[0m  [38;2;160;255;220m⢀⣼⣿⣿⣧⡀[0m  [38;2;160;255;220m⣿⣶⣾⣿[0m
[38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢰[38;2;136;92;208m⣿[38;2;125;86;192m⣤[38;2;122;83;188m⣠[38;2;148;99;226m⣿[38;2;129;88;198m⠟[0m    [38;2;160;255;220m⢸⣿[0m         [38;2;160;255;220m⣿⣿⣶⣶⣾⣿⠃[0m  [38;2;160;255;220m⣿⣟⠉⢙⣿⡇[0m [38;2;160;255;220m⣸⣿⠋⠉⢻⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢰⣿⡟⠉⣻⣿⡀⠠⣿⣟⠉⠉⠁[0m [38;2;160;255;220m⠈⣿⣿⠋[0m  [38;2;160;255;220m⢸⣿⣷⣶⣾⣿⠇[0m  [38;2;160;255;220m⣿⣿[0m [38;2;160;255;220m⢠⣿⡿⠉⠹⣿⣿[0m  [38;2;160;255;220m⣾⣿⠋⢙⣿⡇[0m  [38;2;160;255;220m⣿⣿⠛⠉[0m
[38;2;160;255;220m⣿⣿[0m   [38;2;121;83;188m⠹[38;2;151;101;229m⣿[38;2;154;103;234m⣿[38;2;131;90;202m⠏[0m     [38;2;160;255;220m⢸⣿[0m         [38;2;160;255;220m⣿⣿⠿⢿⣿⣇[0m  [38;2;160;255;220m⢸⣿⣿⠿⠿⠿⠇[0m [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢾⣿⣿⠿⠿⠿⠃[0m [38;2;160;255;220m⠻⣿⣿⣦⡄[0m  [38;2;160;255;220m⣿⣿[0m   [38;2;160;255;220m⢸⣿⡿⠿⣿⣿[0m   [38;2;160;255;220m⣿⣿[0m [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⣿⣿[0m [38;2;160;255;220m⢸⣿⣿⡿⠿⠿⠟[0m  [38;2;160;255;220m⣿⡇[0m
[38;2;160;255;220m⣿⣿[0m    [38;2;111;78;172m⠙[38;2;129;88;198m⠋[0m      [38;2;160;255;220m⣸⣿[0m         [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢿⣿⡄[0m [38;2;160;255;220m⠈⣿⣿[0m     [38;2;160;255;220m⢿⣿⡀[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⣸⣿⡇[0m [38;2;160;255;220m⢸⣿⣇[0m      [38;2;160;255;220m⠈⠙⣿⣿[0m  [38;2;160;255;220m⣿⣿[0m   [38;2;160;255;220m⢸⣿⡇[0m [38;2;160;255;220m⢻⣿⡆[0m  [38;2;160;255;220m⣿⣿[0m [38;2;160;255;220m⢸⣿⣇[0m [38;2;160;255;220m⢀⣿⣿[0m [38;2;160;255;220m⠈⣿⣿[0m      [38;2;160;255;220m⣿⡇[0m
[38;2;160;255;220m⢻⣿⣷⣄[0m        [38;2;160;255;220m⣠⣼⣿⡿[0m         [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⠈⣿⣷⡀[0m [38;2;160;255;220m⠻⣿⣷⣶⣿[0m  [38;2;160;255;220m⠘⣿⣿⣿⣿⣿⡇[0m [38;2;160;255;220m⠘⢿⣿⣿⣿⣿⡇[0m  [38;2;160;255;220m⢿⣿⣷⣶⣷[0m  [38;2;160;255;220m⣾⣷⣾⣿⡟[0m  [38;2;160;255;220m⠹⣿⣿⡆[0m [38;2;160;255;220m⢸⣿⡇[0m  [38;2;160;255;220m⢿⣿⡄[0m [38;2;160;255;220m⣿⣿[0m  [38;2;160;255;220m⢻⣿⣿⣿⣿⣿[0m  [38;2;160;255;220m⠸⣿⣿⣶⣾⡆[0m  [38;2;160;255;220m⣿⡇[0m
[0m [38;2;160;255;220m⠙⢿⣿⣷⣄[0m    [38;2;160;255;220m⣠⣶⣿⡿⠛⠁[0m         [38;2;160;255;220m⠙⠋[0m   [38;2;160;255;220m⠉⠛⠁[0m  [38;2;160;255;220m⠈⠛⠛⠋[0m   [38;2;160;255;220m⠈⠛⠋⢹⣿⡇[0m  [38;2;160;255;220m⠈⠛⠋⠈⠛⠁[0m   [38;2;160;255;220m⠉⠛⠛⠉[0m  [38;2;160;255;220m⠉⠛⠛⠋[0m    [38;2;160;255;220m⠉⠛⠁[0m [38;2;160;255;220m⠈⠋[0m   [38;2;160;255;220m⠈⠛⠁[0m [38;2;160;255;220m⠙⠋[0m   [38;2;160;255;220m⠙⠛⠁⠉⠉[0m   [38;2;160;255;220m⠈⠙⠛⠋⠁[0m  [38;2;160;255;220m⠛⠁[0m
[0m   [38;2;160;255;220m⠉⠿⣿⣿⣦⣠⣾⣿⡿⠋[0m                                [38;2;160;255;220m⢸⣿⡇[0m
[0m     [38;2;160;255;220m⠈⠻⣿⣿⠟⠋[0m                                  [38;2;160;255;220m⢸⣿⠇[0m
[0m       [38;2;160;255;220m⠈⠁[0m                                     [38;2;160;255;220m⠉[0m
EOF
    sleep 0.08
    printf '\033[16A\033[0J'
    printf '\033[?25h'
  fi

  # Фінальний стан
  cat << "EOF"
[0m        [38;2;38;116;95m⡀[0m
[0m     [38;2;38;117;95m⢀[38;2;50;164;127m⣤[38;2;57;184;140m⣾[38;2;57;183;139m⣿[38;2;51;166;128m⣦[38;2;44;140;110m⡀[0m
[0m   [38;2;44;139;110m⢀[38;2;51;164;127m⣴[38;2;56;181;138m⣿[38;2;56;183;139m⣿[38;2;52;166;128m⠿[38;2;49;156;121m⠿[38;2;55;178;136m⣿[38;2;57;184;141m⣿[38;2;52;168;130m⣶[38;2;43;137;109m⣀[0m
[0m [38;2;42;132;106m⣠[38;2;55;179;137m⣴[38;2;59;193;146m⣿[38;2;55;178;136m⣿[38;2;50;161;124m⠟[38;2;41;126;101m⠁[0m   [38;2;50;157;123m⠛[38;2;56;179;137m⢿[38;2;60;197;149m⣿[38;2;55;178;136m⣧[38;2;48;152;119m⣄[0m
[38;2;50;162;125m⣼[38;2;60;194;147m⣿[38;2;56;183;140m⡿[38;2;49;157;122m⠋[38;2;38;117;95m⠁[0m       [38;2;45;143;112m⠙[38;2;53;172;132m⢿[38;2;60;194;147m⣿[38;2;52;168;130m⣷[0m         [38;2;49;156;121m⣴[38;2;61;198;150m⣶[38;2;60;194;148m⣶[38;2;59;192;145m⣶[38;2;54;175;134m⣶[38;2;47;151;119m⣄[0m                                              [38;2;45;142;112m⢰[38;2;61;199;151m⣶[38;2;60;195;148m⣶[38;2;59;193;146m⣶[38;2;56;181;138m⣶[38;2;47;150;117m⣦[38;2;36;111;92m⡀[0m  [38;2;46;145;114m⣴[38;2;49;156;122m⣦[0m      [38;2;53;171;132m⣴[38;2;49;157;122m⣦[0m
[38;2;54;174;133m⣿[38;2;54;176;135m⣿[0m        [38;2;126;87;195m⢀[38;2;122;84;189m⣄[0m  [38;2;51;163;126m⢻[38;2;57;183;140m⣿[0m         [38;2;50;160;124m⣿[38;2;60;193;147m⣿[38;2;52;167;129m⠟[38;2;55;177;135m⠛[38;2;53;171;131m⢿[38;2;62;203;154m⣿[38;2;53;170;131m⡇[0m                                        [38;2;47;150;117m⣠[38;2;50;161;125m⣄[0m   [38;2;49;154;120m⢸[38;2;62;204;154m⣿[38;2;52;167;129m⡟[38;2;53;174;133m⠛[38;2;57;184;140m⠻[38;2;61;199;150m⣿[38;2;53;172;132m⣧[0m  [38;2;50;162;126m⠻[38;2;49;156;122m⡟[0m      [38;2;54;173;133m⣿[38;2;50;160;124m⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m       [38;2;120;83;185m⢠[38;2;142;96;218m⣿[38;2;131;89;200m⡟[0m  [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m   [38;2;57;186;141m⣿[38;2;51;163;126m⣿[0m                                        [38;2;52;169;130m⣿[38;2;54;175;134m⣿[38;2;39;119;97m⡀[0m  [38;2;49;154;120m⢸[38;2;59;192;146m⣿[38;2;38;116;94m⡇[0m  [38;2;49;157;123m⣻[38;2;58;187;143m⣿[0m          [38;2;54;175;134m⣿[38;2;50;159;124m⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m      [38;2;129;88;198m⢠[38;2;148;99;225m⣿[38;2;135;91;207m⠟[0m   [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;39;121;97m⢀[38;2;60;195;148m⣿[38;2;52;168;129m⡟[0m  [38;2;43;138;109m⣠[38;2;52;167;129m⣾[38;2;53;175;134m⣿[38;2;55;177;136m⣿[38;2;49;158;123m⣦[0m  [38;2;41;127;102m⢀[38;2;52;168;129m⣴[38;2;55;180;137m⣿[38;2;53;174;133m⣿[38;2;50;161;125m⣿[38;2;58;187;143m⣿[38;2;39;119;97m⡆[0m [38;2;45;141;112m⢸[38;2;58;189;144m⣿[38;2;40;121;98m⡆[0m [38;2;40;122;99m⢰[38;2;60;195;148m⣿[38;2;45;142;112m⡇[0m  [38;2;51;164;127m⣠[38;2;52;167;129m⣿[38;2;54;176;135m⣿[38;2;53;171;131m⣿[38;2;49;160;124m⣄[0m  [38;2;48;151;118m⣰[38;2;53;170;130m⣿[38;2;54;175;134m⣿[38;2;53;170;130m⣿[38;2;47;149;116m⡇[0m [38;2;48;155;121m⢺[38;2;64;209;157m⣿[38;2;65;212;159m⣿[38;2;58;190;144m⣿[38;2;40;126;101m⡇[0m [38;2;49;154;120m⢸[38;2;59;192;146m⣿[38;2;38;116;94m⡇[0m  [38;2;51;166;128m⣿[38;2;54;174;134m⣿[0m  [38;2;50;160;123m⣿[38;2;53;172;132m⣷[0m  [38;2;46;147;115m⣠[38;2;54;176;134m⣾[38;2;56;183;139m⣿[38;2;54;174;133m⣿[38;2;62;203;153m⣿[38;2;50;159;124m⣿[0m  [38;2;50;163;126m⢀[38;2;52;167;129m⣼[38;2;53;173;133m⣿[38;2;54;176;135m⣿[38;2;50;163;126m⣧[38;2;43;136;108m⡀[0m  [38;2;58;187;143m⣿[38;2;53;168;130m⣶[38;2;55;178;136m⣾[38;2;54;176;135m⣿[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m  [38;2;106;74;165m⢰[38;2;136;92;208m⣿[38;2;125;86;192m⣤[38;2;122;83;188m⣠[38;2;148;99;226m⣿[38;2;129;88;198m⠟[0m    [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;153m⣿[38;2;58;186;142m⣶[38;2;57;183;140m⣶[38;2;58;189;143m⣾[38;2;58;188;143m⣿[38;2;45;144;113m⠃[0m  [38;2;56;182;139m⣿[38;2;53;171;132m⣟[38;2;42;133;106m⠉[38;2;47;151;118m⢙[38;2;59;193;146m⣿[38;2;45;141;111m⡇[0m [38;2;51;164;127m⣸[38;2;61;199;150m⣿[38;2;49;158;123m⠋[38;2;47;149;117m⠉[38;2;53;170;131m⢻[38;2;66;216;162m⣿[38;2;39;119;97m⡇[0m [38;2;48;150;118m⢸[38;2;62;201;152m⣿[38;2;40;121;98m⡇[0m [38;2;40;122;99m⢸[38;2;64;207;156m⣿[38;2;48;151;118m⡇[0m [38;2;45;143;112m⢰[38;2;58;190;144m⣿[38;2;47;149;116m⡟[38;2;42;131;105m⠉[38;2;49;158;123m⣻[38;2;58;188;143m⣿[38;2;38;117;95m⡀[38;2;37;114;93m⠠[38;2;58;188;143m⣿[38;2;51;164;127m⣟[38;2;41;128;102m⠉[38;2;43;134;106m⠉⠁[0m [38;2;39;121;99m⠈[38;2;55;177;136m⣿[38;2;57;183;140m⣿[38;2;42;133;106m⠋[0m  [38;2;49;154;120m⢸[38;2;64;209;157m⣿[38;2;57;183;140m⣷[38;2;56;182;139m⣶[38;2;57;183;140m⣾[38;2;60;194;147m⣿[38;2;49;155;121m⠇[0m  [38;2;52;169;130m⣿[38;2;54;173;133m⣿[0m [38;2;41;128;102m⢠[38;2;57;184;140m⣿[38;2;52;170;131m⡿[38;2;47;149;117m⠉[38;2;47;150;117m⠹[38;2;60;196;149m⣿[38;2;50;159;124m⣿[0m  [38;2;54;174;134m⣾[38;2;53;171;131m⣿[38;2;42;130;104m⠋[38;2;44;138;109m⢙[38;2;58;189;144m⣿[38;2;53;170;131m⡇[0m  [38;2;65;211;159m⣿[38;2;55;179;137m⣿[38;2;48;151;118m⠛[38;2;48;152;118m⠉[0m
[38;2;54;174;133m⣿[38;2;52;168;130m⣿[0m   [38;2;121;83;188m⠹[38;2;151;101;229m⣿[38;2;154;103;234m⣿[38;2;131;90;202m⠏[0m     [38;2;53;168;130m⢸[38;2;57;182;139m⣿[0m         [38;2;50;160;124m⣿[38;2;62;202;152m⣿[38;2;53;171;132m⠿[38;2;55;175;134m⢿[38;2;62;203;153m⣿[38;2;51;165;128m⣇[0m  [38;2;41;127;101m⢸[38;2;62;201;152m⣿[38;2;58;189;144m⣿[38;2;53;171;132m⠿[38;2;55;177;136m⠿[38;2;57;185;141m⠿[38;2;48;152;119m⠇[0m [38;2;52;168;129m⣿[38;2;51;163;126m⣿[0m  [38;2;48;153;119m⢸[38;2;65;215;161m⣿[38;2;39;119;97m⡇[0m [38;2;48;150;118m⢸[38;2;62;201;152m⣿[38;2;40;121;98m⡇[0m [38;2;40;122;99m⢸[38;2;64;207;156m⣿[38;2;48;151;118m⡇[0m [38;2;48;154;121m⢾[38;2;63;205;154m⣿[38;2;54;175;134m⣿[38;2;53;171;132m⠿[38;2;56;181;138m⠿[38;2;56;179;137m⠿[38;2;40;122;98m⠃[0m [38;2;52;167;129m⠻[38;2;55;177;135m⣿[38;2;53;172;132m⣿[38;2;53;171;132m⣦[38;2;46;145;114m⡄[0m  [38;2;51;164;127m⣿[38;2;53;171;132m⣿[0m   [38;2;49;154;120m⢸[38;2;64;208;157m⣿[38;2;53;168;129m⡿[38;2;55;179;137m⠿[38;2;62;205;154m⣿[38;2;54;174;134m⣿[0m   [38;2;52;169;130m⣿[38;2;54;173;133m⣿[0m [38;2;51;162;125m⢸[38;2;59;193;147m⣿[38;2;39;122;98m⡇[0m  [38;2;54;173;133m⣿[38;2;50;159;124m⣿[0m [38;2;38;118;96m⢸[38;2;59;193;146m⣿[38;2;60;193;147m⣿[38;2;52;167;129m⡿[38;2;54;175;134m⠿[38;2;58;188;143m⠿[38;2;46;144;113m⠟[0m  [38;2;64;210;158m⣿[38;2;56;179;137m⡇[0m
[38;2;54;174;133m⣿[38;2;53;171;131m⣿[0m    [38;2;111;78;172m⠙[38;2;129;88;198m⠋[0m      [38;2;51;161;125m⣸[38;2;57;182;138m⣿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;53;170;131m⢿[38;2;58;188;143m⣿[38;2;44;140;110m⡄[0m [38;2;38;117;95m⠈[38;2;59;193;146m⣿[38;2;51;163;127m⣿[0m     [38;2;52;165;128m⢿[38;2;56;183;140m⣿[38;2;39;120;97m⡀[0m [38;2;50;161;125m⢸[38;2;66;215;162m⣿[38;2;39;119;97m⡇[0m [38;2;46;144;114m⢸[38;2;64;210;158m⣿[38;2;46;145;114m⡇[0m [38;2;44;138;110m⣸[38;2;64;207;156m⣿[38;2;48;151;118m⡇[0m [38;2;47;147;116m⢸[38;2;60;196;149m⣿[38;2;48;153;120m⣇[0m      [38;2;41;127;102m⠈[38;2;47;151;118m⠙[38;2;55;177;135m⣿[38;2;54;174;133m⣿[0m  [38;2;50;160;123m⣿[38;2;55;177;136m⣿[0m   [38;2;49;154;120m⢸[38;2;59;192;146m⣿[38;2;38;116;94m⡇[0m [38;2;48;154;120m⢻[38;2;60;195;148m⣿[38;2;49;156;121m⡆[0m  [38;2;52;169;130m⣿[38;2;54;173;133m⣿[0m [38;2;45;141;112m⢸[38;2;59;192;146m⣿[38;2;47;150;117m⣇[0m [38;2;41;126;101m⢀[38;2;57;183;140m⣿[38;2;50;159;124m⣿[0m [38;2;37;111;91m⠈[38;2;54;175;134m⣿[38;2;55;178;136m⣿[0m      [38;2;64;209;158m⣿[38;2;55;176;135m⡇[0m
[38;2;52;168;130m⢻[38;2;61;199;150m⣿[38;2;53;172;132m⣷[38;2;46;144;113m⣄[0m        [38;2;41;128;102m⣠[38;2;52;165;128m⣼[38;2;61;198;149m⣿[38;2;54;172;132m⡿[0m         [38;2;50;160;124m⣿[38;2;54;172;133m⣿[0m  [38;2;43;132;106m⠈[38;2;59;193;147m⣿[38;2;54;173;133m⣷[38;2;37;114;93m⡀[0m [38;2;48;149;117m⠻[38;2;57;185;141m⣿[38;2;54;176;135m⣷[38;2;52;167;129m⣶[38;2;48;156;121m⣿[0m  [38;2;50;162;125m⠘[38;2;56;183;140m⣿[38;2;57;187;142m⣿[38;2;52;168;129m⣿[38;2;57;185;141m⣿[38;2;66;216;162m⣿[38;2;39;119;97m⡇[0m [38;2;39;121;98m⠘[38;2;57;186;142m⢿[38;2;60;195;148m⣿[38;2;54;174;134m⣿[38;2;55;178;136m⣿[38;2;62;201;152m⣿[38;2;48;151;118m⡇[0m  [38;2;50;159;124m⢿[38;2;57;185;141m⣿[38;2;52;168;129m⣷[38;2;53;170;130m⣶[38;2;48;155;121m⣷[0m  [38;2;49;157;122m⣾[38;2;51;166;128m⣷[38;2;52;168;129m⣾[38;2;57;189;143m⣿[38;2;50;161;125m⡟[0m  [38;2;44;139;111m⠹[38;2;59;194;147m⣿[38;2;53;170;131m⣿[38;2;42;130;103m⡆[0m [38;2;49;154;120m⢸[38;2;59;192;146m⣿[38;2;38;116;94m⡇[0m  [38;2;55;179;137m⢿[38;2;57;184;140m⣿[38;2;42;130;104m⡄[0m [38;2;52;169;130m⣿[38;2;54;173;133m⣿[0m  [38;2;52;166;128m⢻[38;2;59;193;146m⣿[38;2;54;175;134m⣿[38;2;52;165;128m⣿[38;2;60;194;147m⣿[38;2;49;157;122m⣿[0m  [38;2;49;156;122m⠸[38;2;56;180;137m⣿[38;2;54;173;132m⣿[38;2;52;169;130m⣶[38;2;52;168;129m⣾[38;2;42;134;107m⡆[0m  [38;2;64;209;158m⣿[38;2;55;176;135m⡇[0m
[0m [38;2;49;158;122m⠙[38;2;53;171;131m⢿[38;2;60;195;148m⣿[38;2;55;176;135m⣷[38;2;51;162;125m⣄[0m    [38;2;46;144;114m⣠[38;2;54;174;133m⣶[38;2;59;193;146m⣿[38;2;56;182;138m⡿[38;2;49;160;124m⠛[38;2;38;118;95m⠁[0m         [38;2;44;137;109m⠙[38;2;48;150;118m⠋[0m   [38;2;46;144;114m⠉[38;2;50;158;123m⠛[38;2;42;131;105m⠁[0m  [38;2;44;138;109m⠈[38;2;46;148;116m⠛[38;2;49;157;123m⠛[38;2;44;142;112m⠋[0m   [38;2;46;145;114m⠈[38;2;47;149;116m⠛[38;2;48;150;117m⠋[38;2;49;155;121m⢹[38;2;65;215;161m⣿[38;2;39;119;97m⡇[0m  [38;2;42;134;107m⠈[38;2;47;150;118m⠛[38;2;46;146;114m⠋[38;2;38;116;95m⠈[38;2;45;144;114m⠛[38;2;46;143;113m⠁[0m   [38;2;45;142;112m⠉[38;2;48;154;120m⠛[38;2;49;154;119m⠛[38;2;44;139;111m⠉[0m  [38;2;45;141;111m⠉[38;2;48;151;118m⠛[38;2;49;158;122m⠛[38;2;44;141;110m⠋[0m    [38;2;47;150;117m⠉[38;2;48;155;121m⠛[38;2;47;151;118m⠁[0m [38;2;46;145;114m⠈[38;2;51;164;127m⠋[0m   [38;2;46;144;113m⠈[38;2;52;166;128m⠛[38;2;48;154;120m⠁[0m [38;2;46;146;114m⠙[38;2;48;151;119m⠋[0m   [38;2;45;141;111m⠙[38;2;47;150;117m⠛[38;2;46;144;113m⠁[38;2;44;139;110m⠉[38;2;45;143;113m⠉[0m   [38;2;41;129;103m⠈[38;2;48;153;119m⠙[38;2;50;159;123m⠛[38;2;47;151;118m⠋[38;2;37;114;93m⠁[0m  [38;2;51;162;125m⠛[38;2;52;167;129m⠁[0m
[0m   [38;2;41;129;103m⠉[38;2;53;173;132m⠿[38;2;57;186;142m⣿[38;2;56;182;139m⣿[38;2;47;148;116m⣦[38;2;49;157;122m⣠[38;2;56;184;140m⣾[38;2;58;189;144m⣿[38;2;54;174;133m⡿[38;2;44;138;108m⠋[0m                                [38;2;48;152;119m⢸[38;2;65;215;161m⣿[38;2;39;119;97m⡇[0m
[0m     [38;2;47;150;118m⠈[38;2;52;169;130m⠻[38;2;58;188;143m⣿[38;2;60;197;149m⣿[38;2;56;180;138m⠟[38;2;43;136;107m⠋[0m                                  [38;2;46;148;116m⢸[38;2;63;208;157m⣿[38;2;39;119;97m⠇[0m
[0m       [38;2;38;115;93m⠈[38;2;39;120;97m⠁[0m                                     [38;2;38;117;95m⠉[0m
EOF
}
print_banner() {
  print_ascii_logo
  printf '%s\n' "$C_DIM"
  printf '  Request-Rider · єдиний скрипт запуску\n'
  printf '  %s\n' "$C_OFF"
  printf '    web        http://127.0.0.1:%s\n' "$RUNSERVER_PORT"
  printf '    engine     %s\n' "$ENGINE_URL"
  printf '    proxy      %s\n' "$PASSIVE_PROXY_URL"
  printf '    worker     %s\n' "$BROWSER_WORKER_URL"
  printf '    postgres   %s:%s/%s\n' "$POSTGRES_HOST" "$POSTGRES_PORT" "$POSTGRES_DB"
  printf '    redis      %s\n' "$CELERY_BROKER_URL"
}

print_status() {
  printf '\n%-16s %-24s %s\n' 'СЕРВІС' 'АДРЕСА' 'СТАН'
  printf '%s\n' '--------------------------------------------------------------'

  # Рядок стану читається очима людини, тому він каже саме «живий/мертвий»,
  # а не «процес десь існує». Стан береться з того самого health-ендпоінта,
  # на якому крок запуску чекав готовності, тож таблиця не може
  # розійтися з тим, що скрипт щойно перевірив.
  #
  # _row приймає стан ТРЕТІМ аргументом і перевіряє саме його. Раніше
  # порівнювався другий, тобто адреса, тому будь-який живий сервіс
  # друкувався як DOWN — оператор бачив стек, який сам скрипт щойно
  # перевірив, і не міг йому повірити.
  _row() { # $1=ім'я  $2=адреса  $3=up|down  $4=опц. примітка
    local note=""
    [ -n "${4:-}" ] && note=" ${C_DIM}($4)${C_OFF}"
    if [ "$3" = up ]; then
      printf '%-16s %-24s %sUP%s%s\n' "$1" "$2" "$C_OK" "$C_OFF" "$note"
    else
      printf '%-16s %-24s %sDOWN%s%s\n' "$1" "$2" "$C_ERR" "$C_OFF" "$note"
    fi
  }

  local owned='' name pid stime cmdline now_stime ollama_owned=0
  while read -r name pid stime cmdline; do
    [ -n "${name:-}" ] || continue
    now_stime="$(_proc_starttime "$pid" 2>/dev/null)" || now_stime=''
    if [ -n "$now_stime" ] && [ "$now_stime" = "$stime" ]; then
      owned="$owned $name($pid)"
      [ "$name" = 'ollama' ] && ollama_owned=1
    fi
  done < <(owned_processes)

  local s
  s=down; http_ok "http://127.0.0.1:$RUNSERVER_PORT/" && s=up
  _row 'web' "127.0.0.1:$RUNSERVER_PORT" "$s"
  s=down; http_ok "$ENGINE_URL/health" && s=up
  _row 'engine' "127.0.0.1:$ENGINE_PORT" "$s"
  s=down; http_ok "$BROWSER_WORKER_URL/health" && s=up
  _row 'browser-worker' "127.0.0.1:$WORKER_PORT" "$s"
  s=down
  # `-d postgres`: іменує базу, яка точно є, щоб проба не іменувала `kali`.
  pg_isready -h 127.0.0.1 -p "$POSTGRES_PORT" -d postgres -q 2>/dev/null && s=up
  _row 'postgres' "127.0.0.1:$POSTGRES_PORT" "$s"
  s=down; redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1 && s=up
  _row 'redis' "127.0.0.1:$REDIS_PORT" "$s"
  if have_cmd gvmd || [ -S "$GVM_SOCKET" ] || ss -tln 2>/dev/null | grep -q ':9392 '; then
    s=down
    if ss -tln 2>/dev/null | grep -q ':9392 ' || [ -S "$GVM_SOCKET" ]; then
      s=up
    fi
    _row 'gvm' "127.0.0.1:9392" "$s"
  fi
  if have_cmd tor && { [ "${RR_ROUTE_VIA_TOR:-0}" = "1" ] || ss -tln 2>/dev/null | grep -q ":$SOCKS_PORT "; }; then
    s=down; ss -tln 2>/dev/null | grep -q ":$SOCKS_PORT " && s=up
    _row 'tor' "127.0.0.1:$SOCKS_PORT" "$s"
  fi
  if _find_ollama_bin >/dev/null 2>&1 || [ "${RR_ENABLE_OLLAMA:-0}" = "1" ] || http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags"; then
    s=down; http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags" && s=up
    local ollama_note=""
    if [ "$s" = up ] && [ "$ollama_owned" -eq 0 ]; then
      ollama_note='зовнішня, не від start.sh'
    elif [ "$s" = down ] && [ "${RR_ENABLE_OLLAMA:-0}" != "1" ]; then
      ollama_note='вимкнено у профілі'
    fi
    _row 'ollama' "127.0.0.1:$OLLAMA_PORT" "$s" "$ollama_note"
  fi

  # Що саме зможе зупинити `--stop`. Умова та сама, що й при зупинці:
  # процес знайдено **і** його starttime у /proc досі той самий.
  # Перелік береться з тієї самої функції, що й у `stop_stack`, інакше
  # таблиця могла б казати «контролю немає» про стек, який `--stop` зараз
  # зупинить.
  printf '\n'
  if [ -n "$owned" ]; then
    printf '%-16s %-24s %s%s%s\n' 'контроль' "$STATE_FILE" "$C_OK" "$owned" "$C_OFF"
  else
    printf '%-16s %-24s %s%s%s\n' 'контроль' 'немає' "$C_DIM" 'жодного живого процесу' "$C_OFF"
  fi
  printf '\n'
}

# ─────────────────────────── Крок 1: пакети ──────────────────────────
#
# Тільки те, без чого застосунок не стартує. Docker навмисно не
# перевіряється: вибраний нативний режим, compose не бере участі.

_engine_needs_build() {
  [ ! -x "$ENGINE_BINARY" ] && return 0
  [ -n "$(find "$ENGINE_DIR" \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' \) -newer "$ENGINE_BINARY" -print -quit 2>/dev/null)" ]
}

_httpx_needs_build() {
  [ "${RR_ENABLE_HTTPX:-1}" = "1" ] && [ ! -x "$BIN_DIR/httpx" ] && ! have_cmd httpx
}

_go_work_needed() {
  [ "$RUN_CHECK" -eq 1 ] && return 0
  _engine_needs_build && return 0
  _httpx_needs_build && return 0
  return 1
}

ensure_packages() {
  step 'Системні пакети'

  # Лише реальні runtime-залежності. `npm` не використовується ніде в проєкті;
  # `node` потрібен тільки для `--check` (`node --check`), бо Playwright має
  # власний вбудований драйвер Node; `tor` потрібен лише коли активовано
  # маршрутизацію через Tor; `go` — коли потрібна збірка або `--check`.
  local wanted=(
    'curl:curl'
    'git:git'
    'psql:postgresql-client'
    'redis-cli:redis-tools'
    'redis-server:redis-server'
  )

  if _go_work_needed; then
    wanted+=('go:golang-go')
  else
    skip 'go — не потрібен (бінарники engine та httpx актуальні)'
  fi

  if [ "$RUN_CHECK" -eq 1 ]; then
    wanted+=('node:nodejs')
  else
    skip 'node/npm — не потрібні для звичайного запуску (node використовується лише в --check)'
  fi

  if { [ -n "${ROUTE_ADDRESS:-}" ] || [ "${RR_ROUTE_VIA_TOR:-0}" = "1" ]; } \
     && { have_cmd tor || [ "${RR_INSTALL_TOR:-0}" = "1" ] || [ "$RUN_NON_INTERACTIVE" -eq 1 ]; }; then
    wanted+=('tor:tor')
  else
    skip 'tor — пропущено (встановити й увімкнути: ./start.sh --install tor або RR_ROUTE_VIA_TOR=1)'
  fi

  local missing=() entry cmd pkg
  for entry in "${wanted[@]}"; do
    cmd="${entry%%:*}"
    pkg="${entry#*:}"
    if have_cmd "$cmd"; then
      skip "$cmd — встановлено"
    else
      missing+=("$pkg")
      info "$cmd — бракує ($pkg)"
    fi
  done

  # Сервер PostgreSQL перевіряється НЕ через `command -v pg_ctl`: на Debian
  # і Kali бінарники сервера живуть у /usr/lib/postgresql/<maj>/bin і не
  # потрапляють у PATH, тоді як пакет встановлено. Перевірка лише через
  # PATH змусила б щоразу ставити вже наявний postgresql.
  if find_pg_bin pg_ctl >/dev/null 2>&1 && find_pg_bin initdb >/dev/null 2>&1; then
    skip "PostgreSQL server — встановлено ($(find_pg_bin pg_ctl | xargs dirname))"
  else
    missing+=('postgresql')
    info 'PostgreSQL server (pg_ctl/initdb) — бракує (postgresql)'
  fi

  # python3 + venv: модуль venv не є окремою командою, тому перевіряється
  # спробою імпорту.
  if ! python3 -c 'import venv' >/dev/null 2>&1; then
    missing+=('python3-venv')
    info 'python3-venv — бракує'
  else
    skip 'python3 + venv — встановлено'
  fi

  if [ "${#missing[@]}" -eq 0 ]; then
    ok 'Усі системні пакети на місці'
    return 0
  fi

  # Пароль root не приймається з неінтерактивного входу, тож кажемо
  # одразу, що робити, замість падати на 'sudo: a password is required'
  # після довгої паузи вже всередині apt.
  if [ -n "$SUDO" ] && ! sudo -n true 2>/dev/null; then
    if [ -t 0 ]; then
      info 'потрібен пароль root — введіть його у запиті sudo'
    else
      printf '      бракує: %s\n' "${missing[*]}" >&2
      printf '      встановіть вручну:\n' >&2
      printf "        sudo apt-get install -y %s\n" "${missing[*]}" >&2
      printf '        sudo ./start.sh\n' >&2
      die 'без root неможливо встановити системні пакети (немає інтерактивного терміналу для пароля)'
    fi
  fi

  info "встановлюємо: ${missing[*]}"
  $SUDO apt-get update -qq
  # Без `-qq` на `install`, щоб оператор бачив живий прогрес завантаження й
  # розпакування пакетів, а не «завислий» термінал.
  #
  # `DEBIAN_FRONTEND` стоїть ПЕРЕД `$SUDO`, а не після: коли скрипт уже
  # root, `$SUDO` порожній, і в `$SUDO DEBIAN_FRONTEND=... apt-get` парсер
  # вважає `DEBIAN_FRONTEND=...` іменом команди — виходить
  # `command not found` (rc=127) і жоден пакет не ставиться. З перестановкою
  # рядок є перевизначенням змінної і однаково правий для `sudo` та для
  # прямого запуску від root.
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "${missing[@]}"

  for entry in "${wanted[@]}"; do
    have_cmd "${entry%%:*}" || die "${entry%%:*} не з'явився після встановлення ${entry#*:}"
  done
  find_pg_bin pg_ctl >/dev/null 2>&1 || die "pg_ctl не знайдено після встановлення postgresql"
  python3 -c 'import venv' || die 'python3-venv не імпортується після встановлення'
  ok 'Системні пакети встановлено'
}

# ─────────────────────── Крок 1b: CA у системних коренях ─────────────

ensure_ca_trusted() {
  # Пасивний проксі підписує відповіді власним CA, тому будь-який клієнт, що
  # йде через нього по HTTPS, має довіряти цьому CA. Firefox із Playwright —
  # клієнт, і він не читає `SSL_CERT_FILE`: у нього власне сховище NSS.
  # Виміряно 2026-10-02 без цього кроку: `data/logs/engine.log` містить
  # `Cannot read request from mitm'd client ...: tls: unknown certificate
  # authority`, тобто проксі писав попередження замість трафіку.
  #
  # CA додається, а не замінює системний bundle — інакше зникла б довіра до
  # звичайних публічних HTTPS-цілей, які є основною роботою інструмента.
  step 'CA у системних коренях'

  local crt="$CA_DIR/ca.crt" target='/usr/local/share/ca-certificates/requestrider-engine.crt'
  if [ ! -s "$crt" ]; then
    warn "CA не знайдено за $crt — рушій створить його при першому старті"
    return 0
  fi

  # Порівняння за вмістом, а не за датою: щоб повторний `./start.sh` не писав у
  # /usr/local/share/ca-certificates на кожному запуску й не перезапускав
  # `update-ca-certificates` без потреби.
  if [ -r "$target" ] && cmp -s "$crt" "$target"; then
    skip 'CA движка вже в системних коренях'
    return 0
  fi

  if [ ! -d /usr/local/share/ca-certificates ]; then
    warn 'каталог /usr/local/share/ca-certificates не знайдено — пропускаємо оновлення системних CA'
    return 0
  fi

  local use_sudo=''
  if [ ! -w /usr/local/share/ca-certificates ]; then
    if [ -n "$SUDO" ] && { sudo -n true 2>/dev/null || [ -t 0 ]; }; then
      use_sudo="$SUDO"
    else
      # Не падаємо: стенд працює і без цього, а крок лише прибирає попередження
      # в журналі движка. Тому — попередження і точна команда, як в ensure_packages.
      warn 'системні корені недоступні для запису (потрібен root). Встановіть вручну:'
      warn "  sudo install -m 0644 '$crt' '$target'"
      warn '  sudo update-ca-certificates'
      return 0
    fi
  fi

  if [ -n "$use_sudo" ] && ! sudo -n true 2>/dev/null; then
    info 'потрібен пароль root для оновлення системних CA — введіть його у запиті sudo'
  fi

  # install -m 0644 гарантує права на читання для непривілейованого користувача,
  # щоб наступний `./start.sh` міг перевірити `[ -r "$target" ] && cmp -s` без sudo.
  $use_sudo install -m 0644 "$crt" "$target" || { warn "не вдалося скопіювати CA у $target"; return 0; }
  if $use_sudo update-ca-certificates >/dev/null 2>&1; then
    ok "CA движка додано в системні корені: $target"
  else
    warn "CA скопійовано, але update-ca-certificates не відпрацював; перевірте вручну: sudo update-ca-certificates"
  fi
}

# ─────────────────────────── Крок 2: Go ─────────────────────────────

ensure_go() {
  step 'Go-інструменти'
  if ! _go_work_needed; then
    skip 'бінарники engine та httpx актуальні — завантаження Go-модулів пропущено'
    return 0
  fi
  if ! have_cmd go; then die 'go не знайдено після встановлення пакетів'; fi

  local version
  version="$(go env GOVERSION 2>/dev/null || echo unknown)"
  info "go $version"

  # Якщо локальний кеш GOMODCACHE уже задовольняє весь граф збірки, не
  # витрачаємо час на мережу і не тягнемо зайві транзитивні модулі.
  local list_targets=('./...')
  if _httpx_needs_build; then
    list_targets+=('github.com/projectdiscovery/httpx/cmd/httpx')
  fi
  if [ "$RUN_CHECK" -eq 0 ] && ( cd "$ENGINE_DIR" && GOPROXY=off go list "${list_targets[@]}" >/dev/null 2>&1 ); then
    skip "Go-модулі для збірки вже в локальному кеші ($(go env GOMODCACHE))"
    ok 'Go готовий (локальний кеш)'
    return 0
  fi

  # Завантажуємо лише модулі з engine/go.mod (`go mod download`, БЕЗ `all`,
  # який витягував ~2.5 ГБ транзитивних тестових залежностей).
  # Ланцюг дзеркал зберігається для стійкості при 403/блокуваннях proxy.golang.org.
  local mirror
  for mirror in $GOPROXY_MIRRORS; do
    info "завантажуємо Go-модулі через $mirror (кеш: $(go env GOMODCACHE))"
    if ( cd "$ENGINE_DIR" && GOPROXY="$mirror" go mod download ) \
         >"$LOG_DIR/go-mod.log" 2>&1; then
      ok "Go готовий: модулі завантажено через $mirror"
      return 0
    fi
    warn "$mirror не спрацював; деталі в $LOG_DIR/go-mod.log"
  done
  warn 'жодне дзеркало GOPROXY не спрацювало — збірка engine покаже деталі'
}

# ────────────────────────── Крок 3: venv ─────────────────────────────

# Права на вже наявні журнали, створені до встановлення umask.
#
# `umask 077` вище діє лише на те, що створюється **після** нього. Журнал, який
# залишився від попереднього запуску, може мати старі права. Без цього кроку
# закріплення umask працювало б лише з наступного старту.
harden_service_log_permissions() {
  local hardened=0 file
  for file in "$LOG_DIR"/*.log; do
    [ -f "$file" ] || continue
    if chmod 0600 "$file" 2>/dev/null; then
      hardened=$((hardened + 1))
    fi
  done
  [ "$hardened" -gt 0 ] && info "права 0600 виставлено на $hardened журнал(ів)"
  return 0
}

# Права на секрети в `data/run` — на кожному старті, а не лише при створенні.
#
# `chmod 600` вище стоїть у гілці `else`, тобто виконується тільки коли файлу ще
# немає. Файл, який уже існує, просто читається (`if [ -f … ]; then cat`) і права
# з нього не знімаються — це той самий випадок, що `harden_service_log_permissions`
# лікує для журналів: `umask 077` діє лише на те, що створюється після нього.
#
# Виміряно 2026-10-03 на цьому дереві: `broker_key` мав `0660`, тобто його читала
# і перезаписувала вся група, поки `secret_key` і `compose.env` порядом були
# `0600`. Права прийшли разом із відновленням каталогу. `internal_key` у переліку
# більше немає: ключ видалено, тож файлу не існує.
#
# Перелік файлів явний, а не `chmod -R`, і це не педантизм: у `data/run` живуть
# pid-файли, сокети `.s.PGSQL.*`, а також `torrc` і `stand.route`, які належать
# іншим процесам (`root:docker`). Рекурсивний `chmod` або зламав би стенд, або
# змінив чужі файли — обидва вартості тут гірші за залишені права.
harden_run_secret_permissions() {
  local hardened=0 name file
  for name in broker_key secret_key compose.env; do
    file="$ROOT_DIR/data/run/$name"
    [ -f "$file" ] || continue
    # `chmod` без `-f` падає на файлі, який належить іншому користувачу, а
    # `set -e` перетворив би це на зупинку старту. Права, які не належать
    # цьому процесу, не наш секрет і не наша справа.
    if [ "$(stat -c '%a' "$file" 2>/dev/null)" != "600" ] && chmod 0600 "$file" 2>/dev/null; then
      hardened=$((hardened + 1))
    fi
  done
  [ "$hardened" -gt 0 ] && info "права 0600 виставлено на $hardened секрет(ів) у data/run"
  return 0
}

ensure_web_venv() {
  step 'Python-оточення web'
  mkdir -p "$LOG_DIR"
  local py_sys_ver py_venv_ver
  py_sys_ver="$(python3 -c 'import sys; print(sys.version_info[:2])' 2>/dev/null || true)"
  py_venv_ver="$("$VENV_DIR/bin/python" -c 'import sys; print(sys.version_info[:2])' 2>/dev/null || true)"
  if [ ! -x "$VENV_DIR/bin/python" ] || [ "$py_sys_ver" != "$py_venv_ver" ] || ! "$VENV_DIR/bin/python" -c 'import pip' >/dev/null 2>&1; then
    info 'створюємо venv'
    python3 -m venv --clear "$VENV_DIR" || die 'не вдалося створити web/.venv'
  else
    skip 'web/.venv — вже існує'
  fi

  if "$VENV_DIR/bin/python" -c 'import django, psycopg, celery, redis' >/dev/null 2>&1; then
    skip 'залежності web — вже встановлені'
  else
    info 'встановлюємо web/requirements.txt (Django, psycopg, celery, redis)'
    # A committed lock pins the whole tree to measured versions; the ranges in
    # requirements.txt stay the human-maintained input and the fallback. The hash
    # lock goes first: a fresh install verifies every wheel against digests taken
    # from PyPI metadata, so a substituted file fails loudly instead of running.
    _web_req="$WEB_DIR/requirements.txt"
    _web_hash=""
    [ -f "$WEB_DIR/requirements.lock" ] && _web_req="$WEB_DIR/requirements.lock"
    if [ -f "$WEB_DIR/requirements.hash" ]; then
      _web_req="$WEB_DIR/requirements.hash"
      _web_hash="--require-hashes"
    fi
    "$VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check \
      $_web_hash -r "$_web_req" || die 'не вдалося встановити web-залежності'
  fi
  ok "web-оточення готове: $("$VENV_DIR/bin/python" -c 'import django;print("Django",django.get_version())')"
}

# Модулі поза стандартною бібліотекою, які `worker.py` імпортує на
# старті. Читаються з самого `worker.py`, а не задані списком тут: список
# у скрипті застаріває мовчки, а наступна сесія додає модуль — і перевірка
# знову перевіряє не те, що воркер реально робить на старті.
#
# Транзитивні імпорти ловляться самі: модуль, який імпортує інший, тягне
# і його, тож недоступна залежність на три рівні нижче теж роняє перевірку.
# Stdlib виключено — він не може раптом зникнути.
_worker_required_modules() {
  "$WORKER_VENV_DIR/bin/python" - "$WORKER_DIR/worker.py" <<'PY' 2>/dev/null
import ast
import sys

tree = ast.parse(open(sys.argv[1], encoding="utf-8").read())
names = set()
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        names.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        names.add(node.module.split(".")[0])
optional_modules = set()
# Через кому, а не пробілом: результат вставляється в `import ...`, а
# `import a b` — це SyntaxError. Помилка тут була б непомітною: вона
# ховалася за `2>/dev/null` і виглядала б як «ланцюг імпорту зламаний»,
# тобто крок 04 встановлював би playwright заново й упирався б у die
# навіть з повністю встановленими залежностями.
print(", ".join(sorted(names - set(sys.stdlib_module_names) - optional_modules)))
PY
}

# Чи воркер взагалі імпортується. Без цієї перевірки невдалий імпорт
# виявлявся через 60 секунд очікування health на кроці 11, з одним лише
# шляхом до логу. Виміряно 2026-09-30: відсутня залежність у
# browser-worker давала `browser-worker не піднявся`, а реальна причина —
# `ModuleNotFoundError: No module named 'numpy'` — лежала в
# data/logs/browser-worker.log.
_worker_imports_ok() {
  local mods
  mods="$(_worker_required_modules)"
  [ -n "$mods" ] || return 0
  # `cd "$WORKER_DIR"` обовʼязковий: `anti_detect`, `human_input` —
  # локальні модулі цього каталогу, а `python -c`
  # кладе в `sys.path` поточний каталог. Воркер запускається саме звідти
  # (`cd "$WORKER_DIR"` у `start_browser_worker`), тому й перевірка має
  # бути звідти — інакше вона падає на `No module named 'anti_detect'`
  # при повністю готовому оточенні.
  ( cd "$WORKER_DIR" && "$WORKER_VENV_DIR/bin/python" -c "import $mods" ) >/dev/null 2>&1
}

ensure_agents_env() {
  step 'Агентське оточення: MCP, Harnesses, Skills'
  if [ "${RR_ENABLE_AGENTS_ENV:-1}" != "1" ]; then
    skip 'Агентське оточення (MCP/Skills) вимкнено (RR_ENABLE_AGENTS_ENV=1 — увімкнути)'
    return 0
  fi
  if [ -f "$ROOT_DIR/scripts/bootstrap_agents_env.py" ]; then
    if ! python3 "$ROOT_DIR/scripts/bootstrap_agents_env.py" --verify-only >/dev/null 2>&1; then
      info 'автоматичне налаштування MCP, Harnesses та Skills'
      if python3 "$ROOT_DIR/scripts/bootstrap_agents_env.py"; then
        ok 'агентське оточення активне'
      else
        warn 'не вдалося налаштувати агентське оточення'
      fi
    else
      skip 'агентське оточення (MCP + Harnesses + Skills) — вже готове'
      ok 'агентське оточення активне'
    fi
  fi
}

ensure_worker_venv() {
  step 'Python-оточення browser-worker'
  if [ "${RR_ENABLE_BROWSER:-1}" != "1" ]; then
    skip 'browser-worker вимкнено (RR_ENABLE_BROWSER=1 — увімкнути)'
    return 0
  fi
  local py_sys_ver py_venv_ver
  py_sys_ver="$(python3 -c 'import sys; print(sys.version_info[:2])' 2>/dev/null || true)"
  py_venv_ver="$("$WORKER_VENV_DIR/bin/python" -c 'import sys; print(sys.version_info[:2])' 2>/dev/null || true)"
  if [ ! -x "$WORKER_VENV_DIR/bin/python" ] || [ "$py_sys_ver" != "$py_venv_ver" ] || ! "$WORKER_VENV_DIR/bin/python" -c 'import pip' >/dev/null 2>&1; then
    info 'створюємо venv'
    python3 -m venv --clear "$WORKER_VENV_DIR" || die 'не вдалося створити browser-worker/.venv'
  else
    skip 'browser-worker/.venv — вже існує'
  fi

  if ! _worker_imports_ok; then
    info 'встановлюємо browser-worker/requirements.txt (playwright)'
    # Same lock-first rule as the web venv: an exact record when present,
    # the human-maintained ranges otherwise. Hashes first, for the same reason.
    _worker_req="$WORKER_DIR/requirements.txt"
    _worker_hash=""
    [ -f "$WORKER_DIR/requirements.lock" ] && _worker_req="$WORKER_DIR/requirements.lock"
    if [ -f "$WORKER_DIR/requirements.hash" ]; then
      _worker_req="$WORKER_DIR/requirements.hash"
      _worker_hash="--require-hashes"
    fi
    "$WORKER_VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check \
      $_worker_hash -r "$_worker_req" || die 'не вдалося встановити playwright'
    # Після встановлення перевіряємо знову і, якщо ланцюг імпорту все ще
    # ламається, друкуємо саму помилку. «Не вдалося встановити» тут було б
    # брехнею: залежність може бути не в requirements.txt.
    if ! _worker_imports_ok; then
      printf '%s\n' "$( cd "$WORKER_DIR" && "$WORKER_VENV_DIR/bin/python" \
        -c "import $(_worker_required_modules)" 2>&1 | tail -3 )" >&2
      die 'browser-worker не імпортується після встановлення залежностей; причина вище'
    fi
  else
    skip "залежності встановлено: $(_worker_required_modules)"
  fi
  ok "browser-worker оточення готове: playwright $("$WORKER_VENV_DIR/bin/python" -c 'import playwright;print(playwright.__version__)' 2>/dev/null || echo '?')"

}


# Системні бібліотеки Firefox для Debian/Kali.
#
# `python -m playwright install-deps firefox` тут не працює: у Playwright немає
# списку залежностей для Kali, тож він підставляє ubuntu-20.04, де назви
# пакетів інші. Виміряно на kali-rolling 2026.3 — три імені не існують узагалі:
#
#   libgdk-pixbuf2.0-0     -> у Kali libgdk-pixbuf-2.0-0
#   ttf-unifont            -> Candidate: (none), у Kali unifont
#   ttf-ubuntu-font-family -> пакет лише Ubuntu, у Debian/Kali fonts-ubuntu
#
# разом з тим Rolling перейшов на time64, тому й решту доводиться брати з
# суфіксом `t64` (`libasound2t64`, `libatk1.0-0t64`, `libcups2t64`, ...), а
# Playwright просить назви до переходу. Разом це дає код 100 і стіну рядків
# `E: Unable to locate package`, тоді як сам Firefox запускається.
#
# Тому список будуємо самі й кожну групу пропускаємо через `apt-cache policy`:
# береться перша назва, що має кандидата, а група без кандидата взагалі не
# ставиться — і про відсутні імена повідомляємо, щоб пропуск був видимий.
install_firefox_system_deps() {
  # Один запис — одна залежність; `|` відділяє назви одного пакета в різних
  # дистрибутивах (t64-варіант Kali проти назви до переходу).
  local groups=(
    'libasound2t64|libasound2'
    'libatk-bridge2.0-0t64|libatk-bridge2.0-0'
    'libatk1.0-0t64|libatk1.0-0'
    'libatspi2.0-0t64|libatspi2.0-0'
    'libcairo-gobject2'
    'libcairo2'
    'libcups2t64|libcups2'
    'libdbus-1-3'
    'libdrm2'
    'libgbm1'
    'libglib2.0-0t64|libglib2.0-0'
    'libgdk-pixbuf-2.0-0|libgdk-pixbuf2.0-0'
    'libnspr4'
    'libnss3'
    'libpango-1.0-0'
    'libx11-6'
    'libxcb1'
    'libxcomposite1'
    'libxdamage1'
    'libxext6'
    'libxfixes3'
    'libxkbcommon0'
    'libxrandr2'
    'fonts-dejavu-core'
    'fonts-liberation'
    'fonts-noto-color-emoji'
    'unifont|ttf-unifont'
    'fonts-ubuntu|ttf-ubuntu-font-family'
  )

  local installable=() missing=() group label pick name candidate
  for group in "${groups[@]}"; do
    label="${group%%|*}"     # канонічне ім'я — те саме, що просив би Playwright
    pick=''
    while [ -n "$group" ]; do
      name="${group%%|*}"
      group="${group#*|}"
      [ "$group" = "$name" ] && group=''   # більше немає '|' — це остання назва
      candidate="$(apt-cache policy "$name" 2>/dev/null | sed -n 's/^  Candidate: //p')"
      if [ -n "$candidate" ] && [ "$candidate" != '(none)' ]; then
        pick="$name"
        break
      fi
    done
    if [ -n "$pick" ]; then
      installable+=("$pick")
    else
      missing+=("$label")
    fi
  done

  [ "${#missing[@]}" -gt 0 ] && skip "у цьому репозиторії немає: ${missing[*]}"

  if [ "${#installable[@]}" -eq 0 ]; then
    warn 'жодного системного пакета не знайдено — пропускаємо встановлення'
    return 1
  fi

  info "встановлюємо системні бібліотеки Firefox (${#installable[@]} пакетів, потрібен root)"

  # Пароль root не приймається з неінтерактивного входу — кажемо одразу, що
  # робити, замість падати на 'sudo: a password is required' усередині apt.
  # Тут не die: браузер уже може бути працездатним, тож це попередження.
  if [ -n "$SUDO" ] && ! sudo -n true 2>/dev/null; then
    if [ -t 0 ]; then
      info 'потрібен пароль root — введіть його у запиті sudo'
    else
      printf '      бракує системних бібліотек:\n' >&2
      printf "        sudo apt-get install -y %s\n" "${installable[*]}" >&2
      return 1
    fi
  fi

  # `DEBIAN_FRONTEND` ставимо ПЕРЕД `$SUDO`, а не після: коли скрипт уже
  # root, `$SUDO` порожній, і в `$SUDO DEBIAN_FRONTEND=... apt-get` парсер
  # вже вважає `DEBIAN_FRONTEND=...` іменем команди — виходить
  # `command not found`. З перестановкою рядок є перевизначенням змінної
  # і однаково правий для `sudo` та для прямого запуску від root.
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "${installable[@]}"
}

# Запуск Firefox, а не лише наявність бінарника.
#
# `[ -x "$binary" ]` і `INSTALLATION_COMPLETE` доводять тільки те, що файл
# покладено на диск. Рушій при цьому може не стартувати — немає бібліотеки,
# не вдалося створити профіль, sandbox не піднімається, — і тоді помилка
# з'являється пізно, в момент job-у, далеко від місця, де її спричинили.
#
# Повний запуск коштує виміряних ~4-5 с, тож на кожен старт тащити його
# не можна. Натомість кешуємо підпис бінарника (шлях + розмір + mtime) у
# маркер поруч із браузером: доки бінарник не змінився, перевірка вже
# пройшла і повторно не оплачується. Змінили версію — перевіряємо знову.
firefox_launch_ok() {
  local binary="$1"
  # Каталог беремо з тієї ж змінної, яку експортує ensure_playwright_browser,
  # а не з його локальної `browsers_path`: локальна не видима ззовні, і
  # покладання на динамічну область видимості bash тут крихке.
  local browsers="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
  local marker="$browsers/.rr-firefox-launch-ok"
  local signature output rc
  local timeout_s="${RR_FIREFOX_VERIFY_TIMEOUT:-90}"

  signature="$(stat -c '%n %s %Y' "$binary" 2>/dev/null)" || return 1
  [ -n "$signature" ] || return 1

  if [ -f "$marker" ] && [ "$(cat "$marker" 2>/dev/null)" = "$signature" ]; then
    skip 'Firefox уже перевірявся фактичним запуском (бібліотеки на місці)'
    return 0
  fi

  if ! have_cmd timeout; then
    warn 'немає timeout — перевірку запуску пропускаємо'
    return 0
  fi

  info "перевіряємо фактичний запуск Firefox (виміряно ~5 с, таймаут ${timeout_s}с)"
  output="$(timeout "$timeout_s" "$WORKER_VENV_DIR/bin/python" - 2>&1 <<'RRVERIFY'
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.firefox.launch(headless=True)
    page = browser.new_page()
    page.set_content("<h1>rr</h1>")
    assert page.inner_text("h1") == "rr"
    browser.close()
RRVERIFY
)"
  rc=$?

  if [ "$rc" -eq 0 ]; then
    # Неперезаписний маркер: якщо каталог недоступний на запис, перевірка
    # все одно успішна — просто наступний запуск повторить її.
    printf '%s' "$signature" > "$marker" 2>/dev/null || true
    ok 'Firefox запускається — системні бібліотеки на місці'
    return 0
  fi

  # 124 — таймаут, решта — помилка запуску або самого браузера.
  #
  # Показуємо не весь трейс, а рядок винятку: у виводі Playwright він
  # лежить у самому низу, під 17 рядками `File "..."` і `_generated.py`, і
  # саме він називає причину — `Executable doesn't exist`, відсутню
  # бібліотеку або зруйнований профіль. Без нього лишається «Firefox не
  # запускається», що не сказа оператору нічого. Якщо рядка винятку немає,
  # віддаємо останні рядки — вони ближчі до причини, ніж початок стеку.
  local summary
  if [ "$rc" -eq 124 ]; then
    summary="не встиг запуститися за ${timeout_s}с — це таймаут, а не помилка бібліотеки"
  elif [ -z "$output" ]; then
    summary='браузер завершився без виводу (збіглося з нашим assert або з падінням самого процесу)'
  else
    summary="$(printf '%s\n' "$output" | grep -E '^[^ ].*(Error|Exception):' | head -3)"
    [ -n "$summary" ] || summary="$(printf '%s\n' "$output" | tail -3)"
  fi

  warn "Firefox не запускається (rc=$rc). Причина:"
  printf '%s\n' "$summary" | while IFS= read -r line; do
    [ -n "$line" ] || continue
    printf '        %s\n' "$line"
  done
  warn 'решту застосунку це не зупиняє, але browser-driven Target не працюватиме'
  return 1
}

# Playwright-рушій: бібліотека без браузера не запускається, а помилка
# з'являється лише в момент job-у. Тому перевіряємо сам бінарник, а не
# імпорт пакета.
ensure_playwright_browser() {
  step 'Браузер Playwright (Firefox)'
  if [ "${RR_ENABLE_BROWSER:-1}" != "1" ]; then
    skip 'Playwright Firefox вимкнено разом із browser-worker (RR_ENABLE_BROWSER=1 — увімкнути)'
    return 0
  fi
  local browsers_path="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
  local binary browser_revision_dir
  export PLAYWRIGHT_BROWSERS_PATH="$browsers_path"

  if ! binary="$("$WORKER_VENV_DIR/bin/python" - 2>&1 <<'PY'
from playwright.sync_api import sync_playwright

with sync_playwright() as playwright:
    print(playwright.firefox.executable_path)
PY
)"; then
    warn "не удалось получить путь Firefox из Playwright: $binary"
    binary=''
  fi

  if [ -n "$binary" ]; then
    browser_revision_dir="$(dirname "$(dirname "$binary")")"
  else
    browser_revision_dir=''
  fi

  if [ -n "$binary" ] && [ -x "$binary" ] \
      && [ -f "$browser_revision_dir/INSTALLATION_COMPLETE" ]; then
    export FIREFOX_EXECUTABLE_PATH="$binary"
    skip "Firefox уже завантажено: $binary"
    # Файл на місці — ще не доказ, що рушій стартує. Перевірка кешована за
    # підписом бінарника, тож повторні запуски її не повторюють.
    firefox_launch_ok "$binary" \
      || warn 'Firefox завантажено, але не запускається — browser-driven Target не працюватиме'
    ok 'Рушій браузера готовий'
    return 0
  fi

  if [ -n "$binary" ]; then
    warn "Firefox отсутствует или установка не завершена: $binary"
  fi

  # Playwright постачає власний Node.js усередині playwright/driver/, тому
  # системний пакет nodejs тут не потрібен.

  # Не `playwright install-deps`: на Kali він бере ubuntu-20.04-список і
  # падає на трьох іменах, яких тут немає. Див. install_firefox_system_deps.
  # Це попередження, а не зупинка: браузер уже може бути працездатним (на
  # машині без цих пакетів Firefox запускається), тож ламаємо запуск лише
  # тоді, коли сам завантажений рушій не з'явився.
  install_firefox_system_deps \
    || warn 'системні бібліотеки Firefox встановлено не повністю — продовжуємо; ламатися буде лише на завантаженні браузера'

  info 'завантажуємо Firefox (після цього кроку — довго)'
  "$WORKER_VENV_DIR/bin/python" -m playwright install firefox \
    || die 'не вдалося завантажити Firefox для Playwright'

  binary="$("$WORKER_VENV_DIR/bin/python" -c \
    'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.firefox.executable_path); p.stop()')" \
    || die 'не вдалося визначити шлях Firefox Playwright'
  browser_revision_dir="$(dirname "$(dirname "$binary")")"
  [ -x "$binary" ] && [ -f "$browser_revision_dir/INSTALLATION_COMPLETE" ] \
    || die "Firefox завантажено, але очікуваний виконуваний файл або маркер встановлення відсутній: $binary"
  export FIREFOX_EXECUTABLE_PATH="$binary"
  # Щойно завантажений рушій перевіряємо обов'язково: тут ми вже заплатили
  # часом завантаження, 5 с на перевірку не коштують нічого, а зупинка
  # відбувається відразу, поки оператор бачить причину, а не на job-і.
  firefox_launch_ok "$binary" \
    || die 'Firefox завантажено, але не запускається — див. вивід вище'
  ok "Firefox готовий: $FIREFOX_EXECUTABLE_PATH"
}

# Chromium — рушій Playwright для браузерного обходу Target (chromium/chrome/edge).
# Playwright 1.55 очікує ревізію chromium_headless_shell-1187; іноді в
# ~/.cache/ms-playwright лишається лише інша ревізія, і будь-який запуск абінг
# (через `/api/target-browser`) падає на `BrowserType.launch: Executable doesn't
# exist`. Тому тут ми ставимо саме Chromium-білд Playwright, ідемпотентно:
# якщо ревізія вже присутня, нічого не скачуватиметься.
ensure_playwright_chromium() {
  step 'Playwright Chromium (для browser-driven Target)'
  if [ "${RR_ENABLE_BROWSER:-1}" != "1" ]; then
    skip 'Playwright Chromium вимкнено разом із browser-worker (RR_ENABLE_BROWSER=1 — увімкнути)'
    return 0
  fi
  local python_bin="$WORKER_VENV_DIR/bin/python"
  local binary

  binary="$( "$python_bin" -c \
    'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()' \
  2>/dev/null )" || binary=""

  if [ -n "$binary" ] && [ -x "$binary" ]; then
    local browser_revision_dir
    browser_revision_dir="$(dirname "$(dirname "$binary")")"
    if [ -f "$browser_revision_dir/INSTALLATION_COMPLETE" ]; then
      skip "Playwright Chromium уже встановлено: $binary"
      ok "Playwright Chromium готовий: $binary"
      return 0
    fi
  fi

  # За замовчуванням browser-worker використовує Firefox (265 МБ). Завантаження
  # другого повного рушія Chromium + headless_shell (~920 МБ) зроблено opt-in,
  # щоб перший запуск не качав понад 1.18 ГБ браузерів без запиту оператора.
  if [ "${RR_INSTALL_CHROMIUM:-0}" != "1" ]; then
    skip 'Playwright Chromium пропущено за замовчуванням (економія ~920 МБ; RR_INSTALL_CHROMIUM=1 — встановити)'
    return 0
  fi

  if [ -z "$binary" ]; then
    warn 'не вдалося визначити шлях Playwright Chromium — ставимо за замовчуванням (chromium)'
  fi

  info 'завантажуємо Chromium для Playwright (після цього кроку — довго)'
  if ! "$python_bin" -m playwright install chromium; then
    warn 'Playwright Chromium не вдалося завантажити автоматично; у браузерному \
Target буде недоступний `chromium` (деталь у data/logs)'
    return 0
  fi

  binary="$( "$python_bin" -c \
    'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()' \
  2>/dev/null )" || binary=""
  if [ -z "$binary" ] || [ ! -x "$binary" ]; then
    warn 'Playwright Chromium встановлено, але виконуваний файл не визначається'
    return 0
  fi
  local browser_revision_dir
  browser_revision_dir="$(dirname "$(dirname "$binary")")"
  [ -f "$browser_revision_dir/INSTALLATION_COMPLETE" ] \
    || warn "Playwright Chromium встановлено, але маркер INSTALLATION_COMPLETE відсутній: $browser_revision_dir"
  ok "Playwright Chromium готовий: $binary"
  return 0
}


# ───────────────────── Крок 4b: httpx ──────────────────────────────────
ensure_nuclei() {
  step 'Nuclei (сканер шаблонів)'
  if [ "${RR_ENABLE_NUCLEI:-0}" != "1" ]; then
    skip 'Nuclei вимкнено (вбудований Go-сканер працює; увімкнути/встановити: ./start.sh --install nuclei)'
    return 0
  fi
  mkdir -p "$BIN_DIR"

  if [ -n "${RR_NUCLEI_BINARY:-}" ] && [ -x "${RR_NUCLEI_BINARY}" ]; then
    export RR_NUCLEI_BINARY
    ok "RR_NUCLEI_BINARY з оточення: $RR_NUCLEI_BINARY"
  elif [ -x "$BIN_DIR/nuclei" ]; then
    export RR_NUCLEI_BINARY="$BIN_DIR/nuclei"
    skip "бінарник у репозиторії вже є: $BIN_DIR/nuclei"
  elif have_cmd nuclei; then
    export RR_NUCLEI_BINARY="$(command -v nuclei)"
    ok "системний nuclei: $RR_NUCLEI_BINARY ($("$RR_NUCLEI_BINARY" -version 2>&1 | grep -o 'v[0-9.]*' | head -1))"
  else
    if [ "${RR_INSTALL_NUCLEI:-0}" = "1" ] && have_cmd apt-cache && apt-cache show nuclei >/dev/null 2>&1; then
      if _install_optional_apt_pkg 'Nuclei' nuclei && have_cmd nuclei; then
        export RR_NUCLEI_BINARY="$(command -v nuclei)"
        ok "встановлено системний nuclei: $RR_NUCLEI_BINARY"
      fi
    fi
    if [ -z "${RR_NUCLEI_BINARY:-}" ]; then
      warn "nuclei не знайдено: покладіть бінарник у $BIN_DIR/nuclei, встановіть пакет nuclei або задайте RR_NUCLEI_BINARY (вбудований Go-сканер працює без нього)"
      return 0
    fi
  fi

  if [ -z "${RR_NUCLEI_TEMPLATE_DIR:-}" ] && [ -d "$ROOT_DIR/nuclei-templates" ]; then
    export RR_NUCLEI_TEMPLATE_DIR="$ROOT_DIR/nuclei-templates"
    info "шаблони: $RR_NUCLEI_TEMPLATE_DIR"
  fi
}

#
# `bin/` у `.gitignore`, тому бінарник не входить до вихідного дерева і
# збирається безпосередньо із залежностей актуального проєкту (engine/go.mod).
ensure_httpx() {
  step 'ProjectDiscovery httpx'
  if [ "${RR_ENABLE_HTTPX:-1}" != "1" ]; then
    skip 'httpx вимкнено (OSINT HTTP-зондування недоступне; увімкнути: ./start.sh --install httpx)'
    return 0
  fi
  mkdir -p "$BIN_DIR"

  # httpx виконується як окремий процес, а його версія визначається виключно
  # з engine/go.mod, щоб нативний стенд і Docker-контейнер використовували
  # одну й ту саму версію залежності.
  local httpx_version
  httpx_version="$(cd "$ENGINE_DIR" && go list -m -f '{{.Version}}' github.com/projectdiscovery/httpx 2>/dev/null || echo 'go.mod')"
  if [ -x "$BIN_DIR/httpx" ]; then
    skip "httpx уже є: $BIN_DIR/httpx"
  elif have_cmd httpx; then
    ok "системний httpx: $(command -v httpx)"
  else
    info "збираємо httpx ($httpx_version) із engine/go.mod (довго)"
    (cd "$ENGINE_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$BIN_DIR/httpx" github.com/projectdiscovery/httpx/cmd/httpx) \
      || die 'збірка httpx із engine/go.mod не вдалася'
    ok "httpx зібрано: $BIN_DIR/httpx"
  fi
}


# ─────────────────────────── Крок 5: postgres ────────────────────────
#
# Кластер у data/pg, а не системний: порт 55433 не конфліктує з
# системним 5432, а `--check` не ламає те, чим користується інша сесія.

find_pg_bin() {
  local name="$1" dir
  for dir in /usr/lib/postgresql/*/bin /usr/pgsql-*/bin /usr/local/pgsql/bin; do
    [ -x "$dir/$name" ] && { printf '%s' "$dir/$name"; return 0; }
  done
  have_cmd "$name" && { command -v "$name"; return 0; }
  return 1
}

# PostgreSQL відмовляється працювати від root: і initdb, і pg_ctl завершуються
# з «cannot be run as root». Тому визначаємо користувача, від імені якого
# житиме кластер: зазвичай це той, хто запустив скрипт, а якщо через sudo —
# власник репозиторію.
PG_RUNAS_USER=''
resolve_pg_runas() {
  if [ "$(id -u)" -ne 0 ]; then
    PG_RUNAS_USER="$(id -un)"
  elif [ -n "${SUDO_USER:-}" ]; then
    PG_RUNAS_USER="$SUDO_USER"
  else
    PG_RUNAS_USER=postgres
  fi
}

pg_as() {
  if [ "$(id -u)" -eq 0 ] && [ "$(id -un)" != "$PG_RUNAS_USER" ]; then
    if have_cmd runuser; then
      runuser -u "$PG_RUNAS_USER" -- "$@"
    else
      su -s /bin/sh "$PG_RUNAS_USER" -c "$(printf '%q ' "$@")"
    fi
  else
    "$@"
  fi
}

# Власник файлів кластера: якщо скрипт запущено через sudo, каталоги
# створюються від root, а працювати з ними буде SUDO_USER.
pg_own() {
  [ "$(id -u)" -eq 0 ] || return 0
  chown "$PG_RUNAS_USER" "$@" 2>/dev/null || true
}

# Гарантує наявність superuser-ролі $POSTGRES_USER у кластері.
# Якщо каталог data/pg перенесено з іншого ОС-користувача (наприклад, kali -> windows),
# initdb пропустився, кластер піднявся, але роль поточного $POSTGRES_USER у ньому
# відсутня (`FATAL: role "..." does not exist`).
_ensure_pg_role() {
  if psql -X -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" \
       -d postgres -tAc "SELECT 1" >/dev/null 2>&1; then
    return 0
  fi

  if ! printf '%s' "$POSTGRES_USER" | grep -Eq '^[a-zA-Z_][a-zA-Z0-9_.-]*$'; then
    die "некоректне ім'я ролі PostgreSQL: '$POSTGRES_USER'"
  fi

  local init_user="" cand="" super_role=""
  if [ -r "$LOG_DIR/postgres-init.log" ]; then
    init_user="$(sed -n 's/.*owned by user "\([^"]*\)".*/\1/p' "$LOG_DIR/postgres-init.log" 2>/dev/null | head -n 1 || true)"
  fi

  for cand in "$init_user" postgres kali root ubuntu debian user; do
    [ -n "$cand" ] || continue
    [ "$cand" = "$POSTGRES_USER" ] && continue
    if psql -X -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$cand" \
         -d postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname = current_user AND rolsuper" 2>/dev/null | grep -q 1; then
      super_role="$cand"
      break
    fi
  done

  if [ -n "$super_role" ]; then
    # `-X` вимикає ~/.psqlrc, а `-f -` гарантує інтерполяцію psql-змінних
    # `:'target_role'` / `:"target_role"` зі stdin (на відміну від `-c`, де
    # змінні не підставляються і PostgreSQL повертає syntax error at or near ":").
    if psql -X -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$super_role" -d postgres \
         -v target_role="$POSTGRES_USER" -tA -f - \
         <<<"SELECT 1 FROM pg_roles WHERE rolname = :'target_role';" 2>/dev/null | grep -q 1; then
      die "роль PostgreSQL '$POSTGRES_USER' існує, але підключення до $POSTGRES_HOST:$POSTGRES_PORT не вдалося; перевірте pg_hba.conf або POSTGRES_PASSWORD"
    fi
    info "роль PostgreSQL '$POSTGRES_USER' відсутня — створюємо (SUPERUSER) через '$super_role'"
    psql -X -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$super_role" -d postgres \
      -v ON_ERROR_STOP=1 -v target_role="$POSTGRES_USER" -f - \
      <<<'CREATE ROLE :"target_role" WITH SUPERUSER LOGIN;' >/dev/null \
      || die "не вдалося створити роль PostgreSQL '$POSTGRES_USER' через '$super_role'"
    ok "роль PostgreSQL '$POSTGRES_USER' створено"
    return 0
  fi

  local pg_ctl postgres_bin
  pg_ctl="$(find_pg_bin pg_ctl 2>/dev/null || true)"
  postgres_bin="$(find_pg_bin postgres 2>/dev/null || true)"
  if [ -n "$pg_ctl" ] && [ -n "$postgres_bin" ] && [ -s "$PGDATA/PG_VERSION" ] \
       && { [ "$POSTGRES_HOST" = "127.0.0.1" ] || [ "$POSTGRES_HOST" = "localhost" ]; }; then
    info "роль PostgreSQL '$POSTGRES_USER' відсутня — створюємо через single-user режим локального кластера"
    pg_as "$pg_ctl" -D "$PGDATA" -m fast -w -t 30 stop >>"$LOG_DIR/postgres.log" 2>&1 || true
    printf 'CREATE ROLE "%s" WITH SUPERUSER LOGIN;\n' "$POSTGRES_USER" \
      | pg_as "$postgres_bin" --single -D "$PGDATA" postgres >>"$LOG_DIR/postgres.log" 2>&1 \
      || die "не вдалося створити роль PostgreSQL '$POSTGRES_USER' у single-user режимі"
    pg_as "$pg_ctl" -D "$PGDATA" -l "$LOG_DIR/postgres.log" -w -t 60 start \
      >>"$LOG_DIR/postgres.log" 2>&1 \
      || die "кластер не піднявся після створення ролі; деталі в $LOG_DIR/postgres.log"
    wait_for 'PostgreSQL' "pg_isready -h $POSTGRES_HOST -p $POSTGRES_PORT -d postgres -q" 60 \
      || die "PostgreSQL не відповідає після створення ролі; деталі в $LOG_DIR/postgres.log"
    local pg_pid
    pg_pid="$(_pidfile_pid "$PGDATA/postmaster.pid" 2>/dev/null || true)"
    [ -n "$pg_pid" ] && state_record 'postgres' "$pg_pid"
    ok "роль PostgreSQL '$POSTGRES_USER' створено"
    return 0
  fi

  die "роль PostgreSQL '$POSTGRES_USER' не існує у кластері $POSTGRES_HOST:$POSTGRES_PORT і не знайдено superuser-роль для її створення"
}

ensure_postgres() {
  step 'PostgreSQL'
  resolve_pg_runas

  # `-d postgres` називає базу, яка є в будь-якому кластері. Без нього libpq
  # іменує базу за іменем ОС-користувача (`kali`), і сервер пише в лог
  # `FATAL: database "kali" does not exist` — на живому сервері, під час руху.
  # Код повернення pg_isready при цьому лишається 0 (виміряно 2026-09-29 на
  # PostgreSQL 18), тож це не є причиною збою кроку 07: die дає `pg_ctl start`,
  # а не ця проба. Причину збою не встановлено — див. DEVELOPMENT_LOG.md.
  if pg_isready -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -d postgres -q 2>/dev/null; then
    ok "кластер вже відповідає на 127.0.0.1:$POSTGRES_PORT"
  else
    local pg_ctl initdb
    pg_ctl="$(find_pg_bin pg_ctl)" || die 'не знайдено pg_ctl; встановіть postgresql'
    initdb="$(find_pg_bin initdb)" || die 'не знайдено initdb; встановіть postgresql'

    local pg_run_dir="$DATA_DIR/run"
    mkdir -p "$PGDATA" "$pg_run_dir" "$LOG_DIR"
    pg_own "$PGDATA" "$pg_run_dir" "$LOG_DIR"
    chmod 700 "$PGDATA"
    chmod 777 "$pg_run_dir"

    if [ ! -s "$PGDATA/PG_VERSION" ]; then
      # Каталог без PG_VERSION, але вже не порожній, — це не «кластер ще не
      # створювався», а обрив попереднього initdb: він устиг створити частину
      # файлів і не встиг записати PG_VERSION. Звичайний initdb такий каталог
      # відкидає («exists but is not empty»), тому наступний запуск падав би
      # без назви причини, поки оператор не здогадається видалити каталог
      # вручну. Виміряно 2026-09-29 саме так: `initdb не вдався` без жодної
      # згадки про неповний каталог.
      #
      # Каталог не видаляється сам: так ми відрізняємо обрив від даних, які
      # хтось поклав руками, а знищення даних — це рішення власника, а не
      # побічний ефект підготовки (див. «Гарбейж-колектор» у AGENTS.md).
      if [ -n "$(ls -A "$PGDATA" 2>/dev/null)" ]; then
        die "каталог $PGDATA неповний: є файли, але немає PG_VERSION — це обрив попереднього initdb.
      Перевірте, чи немає там даних, і виконайте:
        rm -rf '$PGDATA'
      Після цього запустіть ./start.sh знову."
      fi
      info "ініціалізуємо кластер у $PGDATA від $PG_RUNAS_USER (UTF8, trust)"
      # LC_COLLATE/LC_CTYPE=C разом з UTF8 дають рівний sort_order, а
      # маркер Intruder '§' зберігається — саме через це шаблон
      # requestrider_utf8_tmpl існує окремо.
      pg_as "$initdb" -D "$PGDATA" -U "$POSTGRES_USER" \
        --auth-local=trust --auth-host=trust \
        --encoding=UTF8 --locale=C >>"$LOG_DIR/postgres-init.log" 2>&1 \
        || die "initdb не вдався; деталі в $LOG_DIR/postgres-init.log"
    else
      skip "кластер уже ініціалізовано: $PGDATA"
    fi

    # Порт, listener і канал передачі записуються у postgresql.conf, а
    # не в аргументи pg_ctl: так налаштування переживає перезапуск,
    # який оператор робить вручну, і лишається в одному місці.
    #
    # Значення передаються вже з лапками, і це не прикраса: PostgreSQL
    # парсить значення як конфігураційний лексем, тому `unix_socket_
    # directories = /home/...` без лапок — синтаксична помилка на `/`,
    # і кластер не стартує взагалі.
    if ! grep -q "request-rider managed" "$PGDATA/postgresql.conf" 2>/dev/null; then
      {
        printf '\n# --- request-rider managed (start.sh) ---\n'
        printf "port = '%s'\n" "$POSTGRES_PORT"
        printf "listen_addresses = '127.0.0.1'\n"
        printf "unix_socket_directories = '%s'\n" "$pg_run_dir"
      } >"$LOG_DIR/pgconf.tmp"
      pg_own "$LOG_DIR/pgconf.tmp"
      pg_as sh -c "cat '$LOG_DIR/pgconf.tmp' >> '$PGDATA/postgresql.conf'"
      rm -f "$LOG_DIR/pgconf.tmp"
    else
      # Оновлюємо unix_socket_directories на випадок переміщення каталогу репозиторію
      sed -i "s|^unix_socket_directories = .*|unix_socket_directories = '$pg_run_dir'|" "$PGDATA/postgresql.conf" 2>/dev/null || true
    fi
    pg_own "$PGDATA/postgresql.conf"

    info "запускаємо кластер на 127.0.0.1:$POSTGRES_PORT"
    : >"$LOG_DIR/postgres.log"
    pg_own "$LOG_DIR/postgres.log"
    pg_as "$pg_ctl" -D "$PGDATA" -l "$LOG_DIR/postgres.log" -w -t 60 start \
      >>"$LOG_DIR/postgres.log" 2>&1 \
      || die "кластер не піднявся; деталі в $LOG_DIR/postgres.log"

    # `-d postgres` — див. пояснення біля перевірки вище: іменує базу, яка
    # точно є, щоб у лог сервера не потрапляло `database "kali" does not exist`.
    wait_for 'PostgreSQL' "pg_isready -h $POSTGRES_HOST -p $POSTGRES_PORT -d postgres -q" 60 \
      || die "PostgreSQL не відповідає; деталі в $LOG_DIR/postgres.log"

    # Кластер ми підняли — записуємо його, щоб `--stop` зупинив саме цей.
    # Якщо ми його лише переикористали (крок уже відповідав), запису немає:
    # це не наш процес, і зупиняти його --stop не має права.
    local pg_pid
    pg_pid="$(_pidfile_pid "$PGDATA/postmaster.pid")" \
      || die "postmaster.pid не читається в $PGDATA — немає чого записувати у файлі стану"
    state_record 'postgres' "$pg_pid"
  fi

  # Перевіряємо наявність ролі $POSTGRES_USER перед роботою з БД
  # (критично при перенесенні data/pg на інший ОС-обліковий запис).
  _ensure_pg_role

  # База застосунку. createdb з -E UTF8 -T template0 -l C: база, що
  # успадкувала SQL_ASCII-шаблон кластера, не зберігає '§' і падає
  # DataError усередині випадкового тесту.
  if psql -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" \
        -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$POSTGRES_DB'" 2>/dev/null | grep -q 1; then
    skip "база $POSTGRES_DB уже існує"
  else
    info "створюємо базу $POSTGRES_DB (UTF8)"
    createdb -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" \
      -E UTF8 -T template0 -l C "$POSTGRES_DB" \
      || die "не вдалося створити базу $POSTGRES_DB"
  fi

  # Тестовий шаблон створює сам runner (core.testdb.ensure_test_template)
  # перед setup_databases, саме тому `manage.py test` має бути зеленим на
  # новому кластері без ручного bootstrap. Тут лише перевірка, що
  # кластер взагалі здатний його створити.
  ok "PostgreSQL готовий: $POSTGRES_USER@$POSTGRES_HOST:$POSTGRES_PORT/$POSTGRES_DB"
}

# ─────────────────────────── Крок 6: redis ───────────────────────────

ensure_redis() {
  step 'Redis (брокер)'
  if redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1; then
    ok "Redis уже відповідає на 127.0.0.1:$REDIS_PORT"
    return 0
  fi

  mkdir -p "$REDIS_DIR"
  # AOF з fsync=everysec: чергова задача, зникла при рестарті, — це
  # втрачена робота. dump-файлів немає, бо snapshot-ів нам не треба.
  info "запускаємо Redis на 127.0.0.1:$REDIS_PORT"
  redis-server \
    --port "$REDIS_PORT" \
    --bind 127.0.0.1 \
    --dir "$REDIS_DIR" \
    --appendonly yes \
    --appendfsync everysec \
    --save '' \
    --daemonize yes \
    --pidfile "$REDIS_DIR/redis.pid" \
    --logfile "$LOG_DIR/redis.log" \
    || die 'не вдалося запустити Redis'

  wait_for 'Redis' "redis-cli -p $REDIS_PORT ping" 30 \
    || die "Redis не відповідає; деталі в $LOG_DIR/redis.log"

  local redis_pid
  redis_pid="$(_pidfile_pid "$REDIS_DIR/redis.pid")" \
    || die "redis.pid не читається в $REDIS_DIR — немає чого записувати у файлі стану"
  state_record 'redis' "$redis_pid"
  ok "Redis готовий: $CELERY_BROKER_URL"
}

# ─────────────────────────── Крок 7: tor ────────────────────────────
#
# Tor піднімається лише тоді, коли руш реально через нього
# (ROUTE_ADDRESS / RR_ROUTE_VIA_TOR=1). Демон, яким ніхто не маршрутизує,
# — це «живий мусор»: він тримає процес і не робить нічого.

ensure_tor() {
  step 'Tor (маршрут виходу)'

  local want=0
  [ -n "${ROUTE_ADDRESS:-}" ] && want=1
  [ "${RR_ROUTE_VIA_TOR:-0}" = "1" ] && want=1

  if [ "$want" -eq 0 ]; then
    skip 'не запитано (RR_ROUTE_VIA_TOR=1 — підняти й направити рух)'
    return 0
  fi

  if have_cmd tor && ss -tln 2>/dev/null | grep -q ":$SOCKS_PORT "; then
    ok "Tor уже слухає 127.0.0.1:$SOCKS_PORT"
  elif ! have_cmd tor; then
    if [ "${RR_INSTALL_TOR:-0}" = "1" ]; then
      _install_optional_apt_pkg 'Tor' tor || die 'не вдалося встановити Tor'
    else
      warn 'Tor не встановлено (встановити й запустити: ./start.sh --install tor)'
      return 0
    fi
  fi
  if have_cmd tor && ! ss -tln 2>/dev/null | grep -q ":$SOCKS_PORT "; then
    mkdir -p "$DATA_DIR/tor"
    info "запускаємо Tor (SOCKS $SOCKS_PORT)"
    tor --SocksPort "$SOCKS_PORT" --DataDirectory "$DATA_DIR/tor" \
      --RunAsDaemon 1 --PidFile "$DATA_DIR/tor/tor.pid" \
      --Log 'notice file '"$LOG_DIR"'/tor.log' \
      || die 'не вдалося запустити Tor'
    wait_for 'Tor' "ss -tln 2>/dev/null | grep -q ':$SOCKS_PORT '" 45 \
      || die "Tor не слухає $SOCKS_PORT; деталі в $LOG_DIR/tor.log"

    local tor_pid
    tor_pid="$(_pidfile_pid "$DATA_DIR/tor/tor.pid")" \
      || die "tor.pid не читається в $DATA_DIR/tor — немає чого записувати у файлі стану"
    state_record 'tor' "$tor_pid"
  fi

  export ROUTE_ADDRESS="${ROUTE_ADDRESS:-127.0.0.1:$SOCKS_PORT}"
  ok "Tor готовий, рух engine піде через $ROUTE_ADDRESS"
}

ensure_gvm() {
  step 'OpenVAS / GVM (gvmd)'
  if [ "${RR_SKIP_GVM:-0}" = "1" ]; then
    skip 'OpenVAS / GVM вимкнено через RR_SKIP_GVM=1 (економія ~1.7 ГБ RAM)'
    return 0
  fi
  if ! have_cmd gvmd; then
    if [ "${RR_ENABLE_GVM:-0}" = "1" ] && [ "${RR_INSTALL_GVM:-0}" = "1" ]; then
      if ! _install_optional_apt_pkg 'OpenVAS / GVM' gvm; then
        warn 'не вдалося встановити пакет gvm; OpenVAS / GVM пропущено'
        return 0
      fi
    fi
    if ! have_cmd gvmd; then
      skip 'gvmd не встановлено (опціонально для OpenVAS; встановити: ./start.sh --install gvm)'
      return 0
    fi
  fi

  # Якщо GVM ще не піднятий і оператор явно не попросив RR_ENABLE_GVM=1,
  # не запускаємо автоматично gvm-setup (5–15 хв) та greenbone-feed-sync
  # (десятки хвилин і ~1.7 ГБ RAM). Уже запущений GVM підхоплюється без затримки.
  local gvm_live=0
  if [ -S "$GVM_SOCKET" ] && { ! have_cmd gsad || ss -tln 2>/dev/null | grep -q ':9392 '; }; then
    gvm_live=1
  elif [ -n "$GVM_HOST" ] && ss -tln 2>/dev/null | grep -q ":$GVM_PORT "; then
    gvm_live=1
  fi
  if [ "$gvm_live" -eq 0 ] && [ "${RR_ENABLE_GVM:-0}" != "1" ]; then
    skip 'OpenVAS / GVM пропущено за замовчуванням (економія часу ініціалізації та ~1.7 ГБ RAM; RR_ENABLE_GVM=1 — увімкнути)'
    return 0
  fi

  _gvm_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
      "$@"
    elif sudo -n true >/dev/null 2>&1; then
      sudo -n "$@"
    elif [ -t 0 ]; then
      sudo "$@"
    else
      return 1
    fi
  }

  local gvm_lib_dir="${GVM_LIB_DIR:-/var/lib/gvm}"
  local gvm_openvas_lib_dir="${GVM_OPENVAS_LIB_DIR:-/var/lib/openvas}"
  local gvm_notus_lib_dir="${GVM_NOTUS_LIB_DIR:-/var/lib/notus}"
  local gvm_ospd_run_dir="${GVM_OSPD_RUN_DIR:-/var/run/ospd}"
  local gvm_feed_retry_delay="${GVM_FEED_RETRY_DELAY:-5}"
  local gvm_start_wait="${GVM_START_WAIT:-30}"

  _gvm_is_initialized() {
    if ! _gvm_sudo test -e "$gvm_lib_dir/CA/servercert.pem" \
       || ! _gvm_sudo test -e "$gvm_lib_dir/CA/clientcert.pem"; then
      return 1
    fi
    if have_cmd runuser && have_cmd psql; then
      local has_role="" has_dba="" has_db="" has_ext="" has_meta=""
      has_role="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='_gvm'" postgres 2>/dev/null || true)"
      [ "$has_role" = "1" ] || return 1
      has_dba="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='dba'" postgres 2>/dev/null || true)"
      [ "$has_dba" = "1" ] || return 1
      has_db="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='gvmd'" postgres 2>/dev/null || true)"
      [ "$has_db" = "1" ] || return 1
      has_ext="$(_gvm_sudo runuser -u _gvm -- psql -tAc "SELECT 1 FROM pg_extension WHERE extname='pg-gvm'" gvmd 2>/dev/null || true)"
      [ "$has_ext" = "1" ] || return 1
      has_meta="$(_gvm_sudo runuser -u _gvm -- psql -tAc "SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='meta'" gvmd 2>/dev/null || true)"
      [ "$has_meta" = "1" ] || return 1
    fi
    return 0
  }

  _gvm_feeds_ready() {
    local has_gvmd="" has_nvt="" has_notus="" has_scap="" has_cert=""
    has_gvmd="$(_gvm_sudo find "$gvm_lib_dir/data-objects/gvmd" -maxdepth 3 -name '*.xml' -print -quit 2>/dev/null || true)"
    [ -n "$has_gvmd" ] || return 1
    has_nvt="$(_gvm_sudo find "$gvm_openvas_lib_dir/plugins" -maxdepth 2 -name '*.nasl' -print -quit 2>/dev/null || true)"
    [ -n "$has_nvt" ] || return 1
    has_notus="$(_gvm_sudo find "$gvm_notus_lib_dir/products" -maxdepth 2 -name '*.notus' -print -quit 2>/dev/null || true)"
    [ -n "$has_notus" ] || return 1
    has_scap="$(_gvm_sudo find "$gvm_lib_dir/scap-data" -maxdepth 3 -name 'nvdcve*.gz' -print -quit 2>/dev/null || true)"
    [ -n "$has_scap" ] || return 1
    has_cert="$(_gvm_sudo find "$gvm_lib_dir/cert-data" -maxdepth 3 -name '*.xml' -print -quit 2>/dev/null || true)"
    [ -n "$has_cert" ] || return 1
    return 0
  }

  # Системний PostgreSQL на :5432 — обов'язкова умова для libgvmd: gvm-setup,
  # gvm-check-setup і gvmd ходять саме до нього. Перевіряти
  # `systemctl is-active postgresql` тут не можна: це meta-unit
  # (Type=oneshot, ExecStart=/bin/true, RemainAfterExit=on), який рапортує
  # "active", коли реальний кластер лежить. Виміряно 2026-11-20:
  # is-active postgresql => active (rc=0), is-active postgresql@18-main =>
  # inactive (rc=3), pg_lsclusters => "18 main 5432 down", pg_isready =>
  # no response. Тому готовність визначаємо за фактом приймання з'єднань.
  _gvm_pg_ready() {
    local sock
    if have_cmd pg_isready; then
      for sock in /var/run/postgresql /run/postgresql; do
        pg_isready -h "$sock" -p 5432 -q >/dev/null 2>&1 && return 0
      done
      pg_isready -h 127.0.0.1 -p 5432 -q >/dev/null 2>&1 && return 0
      return 1
    fi
    # pg_isready відсутній — єдиний доступний сигнал це сокет кластера.
    for sock in /var/run/postgresql /run/postgresql; do
      [ -S "$sock/.s.PGSQL.5432" ] && return 0
    done
    return 1
  }

  # Імена unit-ів кластерів, що слухають 5432 (напр. postgresql@18-main).
  # Версія і назва кластера не хардкодяться, бо meta-unit `postgresql`
  # сам кластер не піднімає.
  _gvm_pg_units() {
    if have_cmd pg_lsclusters; then
      pg_lsclusters --no-header 2>/dev/null \
        | awk '$3 == 5432 { print "postgresql@" $1 "-" $2 }'
    fi
  }

  # Піднімає системний PostgreSQL і чекає, поки він почне приймати з'єднання.
  _gvm_pg_start() {
    local unit=""
    if have_cmd systemctl; then
      while IFS= read -r unit; do
        [ -n "$unit" ] || continue
        info "піднімаємо системний PostgreSQL ($unit)..."
        _gvm_sudo systemctl start "$unit" >/dev/null 2>&1 || true
      done <<< "$(_gvm_pg_units || true)"
      # meta-unit не піднімає кластер, але на частині збірок тягне залежності.
      _gvm_sudo systemctl start postgresql >/dev/null 2>&1 || true
      wait_for 'PostgreSQL :5432' '_gvm_pg_ready' 30 || true
    fi
    _gvm_pg_ready
  }

  local gvm_env_file="$DATA_DIR/gvm.env"
  if [ -z "${GVM_PASSWORD:-}" ] && [ -r "$gvm_env_file" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$gvm_env_file"
    set +a
    if [ -n "${GVM_PASSWORD:-}" ]; then
      ok "підхоплено облікові дані GVM з $gvm_env_file"
    fi
  fi

  if [ -n "$GVM_HOST" ] && ss -tln 2>/dev/null | grep -q ":$GVM_PORT "; then
    ok "GVM (gvmd) доступний на $GVM_HOST:$GVM_PORT"
    return 0
  fi

  local cur_user
  cur_user="$(id -un)"

  # Швидкий шлях: якщо GVM (сокет gvmd і, за наявності gsad, :9392) уже активні,
  # не чіпаємо gvm-setup / greenbone-feed-sync / gvm-start і не вимагаємо sudo без потреби.
  local gvm_already_up=0
  if [ -S "$GVM_SOCKET" ] && { ! have_cmd gsad || ss -tln 2>/dev/null | grep -q ':9392 '; }; then
    gvm_already_up=1
  fi

  local has_sudo=0
  if [ "$gvm_already_up" -eq 0 ]; then
    if _gvm_sudo true >/dev/null 2>&1; then
      has_sudo=1
    fi
  fi

  if [ -x /usr/bin/openvas ] && have_cmd setcap; then
    if [ "$has_sudo" -eq 1 ] || _gvm_sudo true >/dev/null 2>&1; then
      _gvm_sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/openvas >/dev/null 2>&1 || true
    fi
  fi

  if getent group _gvm >/dev/null 2>&1 && ! getent group _gvm | grep -Eq "(^|[:,])${cur_user}(,|$)"; then
    if [ "$has_sudo" -eq 1 ] || _gvm_sudo true >/dev/null 2>&1; then
      info "додаємо користувача $cur_user у групу _gvm для доступу до $GVM_SOCKET"
      _gvm_sudo usermod -aG _gvm "$cur_user" >/dev/null 2>&1 || true
    fi
  fi

  if [ "$has_sudo" -eq 1 ] || _gvm_sudo true >/dev/null 2>&1; then
    _gvm_sudo mkdir -p /run/gvmd /run/ospd /var/run/ospd /var/log/gvm >/dev/null 2>&1 || true
    _gvm_sudo chown -R _gvm:_gvm /run/gvmd /run/ospd /var/run/ospd /var/log/gvm 2>/dev/null || true
    _gvm_sudo chmod 775 /run/gvmd /run/ospd /var/run/ospd /var/log/gvm 2>/dev/null || true
  fi

  local gvm_setup_log="$LOG_DIR/gvm-setup.log"
  local gvm_check_log="$LOG_DIR/gvm-check-setup.log"
  local gvm_start_log="$LOG_DIR/gvm-start.log"
  local gvm_needs_setup=0

  if [ "$gvm_already_up" -eq 0 ]; then
    if [ "$has_sudo" -ne 1 ]; then
      if [ ! -S "$GVM_SOCKET" ]; then
        skip 'GVM не запущено (потрібні права sudo; виконайте: sudo gvm-setup && sudo gvm-start)'
        return 0
      fi
    else
      # Переконуємося, що системний PostgreSQL :5432 справді приймає з'єднання
      # перед будь-якою перевіркою БД gvmd і перед gvm-setup. `systemctl
      # is-active postgresql` тут непридатний: meta-unit відповідає "active",
      # коли кластер лежить, і саме через це gvm-setup ішов у мертву БД
      # (виміряно 2026-11-20, див. _gvm_pg_ready).
      if ! _gvm_pg_ready; then
        # Спроба підняти кластер видима: якщо вона не вдасться через права,
        # оператор бачить, що саме робилося, а не тільки кінцевий skip.
        _gvm_pg_start || true
      fi
      if ! _gvm_pg_ready; then
        # Не приховуємо відмову і не пускаємо gvm-setup у мертву БД: він не
        # падає одразу, а 5–15 хв оновлює фіди й завершується помилкою.
        local pg_hint_unit=""
        pg_hint_unit="$(_gvm_pg_units 2>/dev/null | head -n 1 || true)"
        [ -n "$pg_hint_unit" ] || pg_hint_unit='postgresql'
        skip "GVM пропущено: системний PostgreSQL :5432 не приймає з'єднання (перевірка: pg_isready -h /var/run/postgresql -p 5432; підняти: sudo systemctl start $pg_hint_unit)"
        return 0
      fi

      if ! _gvm_is_initialized; then
        gvm_needs_setup=1
      fi

      # 1–2. Перший запуск: зупинити зациклений gvmd та виконати gvm-setup.
      if [ "$gvm_needs_setup" -eq 1 ]; then
        if have_cmd gvm-setup; then
          if have_cmd systemctl; then
            info 'перший запуск GVM: зупиняємо gvmd перед ініціалізацією БД...'
            _gvm_sudo systemctl stop gvmd >/dev/null 2>&1 || true
          fi
          info 'перший запуск GVM: ініціалізуємо БД gvmd, роль _gvm, сертифікати, користувача admin та фіди (gvm-setup — може тривати 5–15 хв)...'
          mkdir -p "$LOG_DIR"
          local gvm_setup_raw="$LOG_DIR/.gvm-setup.raw.$$"
          : > "$gvm_setup_raw"
          chmod 600 "$gvm_setup_raw" 2>/dev/null || true
          local setup_rc=0
          set +e
          set +o pipefail
          _gvm_sudo gvm-setup 2>&1 \
            | tee "$gvm_setup_raw" \
            | sed -u "s/User created with password '[^']*'/User created with password '***REDACTED***'/g"
          setup_rc="${PIPESTATUS[0]:-0}"
          set -o pipefail
          set -e
          local setup_pwd=""
          setup_pwd="$(sed -n "s/.*User created with password '\([^']*\)'.*/\1/p" "$gvm_setup_raw" | head -n 1 || true)"
          sed "s/User created with password '[^']*'/User created with password '***REDACTED***'/g" "$gvm_setup_raw" > "$gvm_setup_log" 2>/dev/null || true
          chmod 600 "$gvm_setup_log" 2>/dev/null || true
          rm -f "$gvm_setup_raw"
          if [ -n "$setup_pwd" ]; then
            export GVM_USER="${GVM_USER:-admin}"
            export GVM_PASSWORD="$setup_pwd"
            mkdir -p "$DATA_DIR"
            umask 077
            printf 'GVM_USER="%s"\nGVM_PASSWORD="%s"\n' "$GVM_USER" "$GVM_PASSWORD" > "$gvm_env_file"
            chmod 600 "$gvm_env_file" 2>/dev/null || true
            ok "збережено згенерований пароль GVM ($GVM_USER) у $gvm_env_file"
          fi
          if [ "$setup_rc" -eq 0 ]; then
            ok "ініціалізацію GVM (gvm-setup) завершено (журнал: $gvm_setup_log)"
          else
            warn "gvm-setup завершився з кодом $setup_rc (деталі в $gvm_setup_log)"
          fi
        elif have_cmd gvmd && have_cmd runuser && have_cmd psql; then
          if have_cmd systemctl; then
            info 'перший запуск GVM: зупиняємо gvmd перед нативною ініціалізацією БД...'
            _gvm_sudo systemctl stop gvmd >/dev/null 2>&1 || true
          fi
          info 'команда gvm-setup відсутня — ініціалізуємо GVM напряму (PostgreSQL _gvm/gvmd, pg-gvm, сертифікати, gvmd --migrate)...'
          mkdir -p "$LOG_DIR"
          : > "$gvm_setup_log"
          chmod 600 "$gvm_setup_log" 2>/dev/null || true
          local native_rc=0
          {
            local has_role="" has_dba="" has_db=""
            has_role="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='_gvm'" postgres 2>/dev/null || true)"
            if [ "$has_role" != "1" ]; then
              _gvm_sudo runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c "CREATE ROLE _gvm WITH LOGIN SUPERUSER;" postgres
            fi
            has_dba="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='dba'" postgres 2>/dev/null || true)"
            if [ "$has_dba" != "1" ]; then
              _gvm_sudo runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c "CREATE ROLE dba WITH SUPERUSER NOINHERIT;" postgres
            fi
            _gvm_sudo runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c "GRANT dba TO _gvm;" postgres
            has_db="$(_gvm_sudo runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='gvmd'" postgres 2>/dev/null || true)"
            if [ "$has_db" != "1" ]; then
              _gvm_sudo runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE gvmd OWNER _gvm;" postgres
            fi
            _gvm_sudo runuser -u postgres -- psql -d gvmd -v ON_ERROR_STOP=1 \
              -c 'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"; CREATE EXTENSION IF NOT EXISTS "pgcrypto"; CREATE EXTENSION IF NOT EXISTS "pg-gvm";'
            if ! _gvm_sudo test -e "$gvm_lib_dir/CA/servercert.pem" \
               || ! _gvm_sudo test -e "$gvm_lib_dir/CA/clientcert.pem"; then
              if have_cmd gvm-manage-certs; then
                _gvm_sudo runuser -u _gvm -- gvm-manage-certs -a \
                  || _gvm_sudo runuser -u _gvm -- gvm-manage-certs -a -f
              fi
            fi
            _gvm_sudo runuser -u _gvm -- gvmd --migrate
          } >> "$gvm_setup_log" 2>&1 || native_rc=$?
          if [ "$native_rc" -eq 0 ] && _gvm_is_initialized; then
            ok "нативну ініціалізацію GVM завершено (журнал: $gvm_setup_log)"
          else
            warn "нативна ініціалізація GVM завершилася з кодом $native_rc (деталі в $gvm_setup_log)"
          fi
        else
          warn 'GVM не ініціалізовано, а команди gvm-setup / psql / runuser відсутні'
        fi
      fi

      # 3. Перевірка фідів через sudo (усі 5 каталогів) та повторна синхронізація при обриві DNS/rsync.
      if have_cmd greenbone-feed-sync && ! _gvm_feeds_ready; then
        local feed_attempt=1 feed_ok=0
        while [ "$feed_attempt" -le 2 ]; do
          if [ "$feed_attempt" -gt 1 ]; then
            warn "повторна спроба синхронізації фідів GVM (${feed_attempt}/2) після паузи ${gvm_feed_retry_delay} с..."
            [ "$gvm_feed_retry_delay" -gt 0 ] && sleep "$gvm_feed_retry_delay"
          else
            info 'синхронізуємо відсутні фіди GVM (greenbone-feed-sync --type all)...'
          fi
          if have_cmd getent && ! getent ahostsv4 feed.community.greenbone.net >/dev/null 2>&1; then
            [ "$gvm_feed_retry_delay" -gt 0 ] && sleep 3
          fi
          if _gvm_sudo greenbone-feed-sync --type all && _gvm_feeds_ready; then
            feed_ok=1
            ok 'фіди GVM синхронізовано'
            break
          fi
          feed_attempt=$((feed_attempt + 1))
        done
        if [ "$feed_ok" -ne 1 ]; then
          warn 'не вдалося завершити greenbone-feed-sync --type all автоматично (виконайте: sudo greenbone-feed-sync --type all)'
        fi
      fi

      # 4. На першому запуску перевірити готовність інсталяції (gvm-check-setup).
      if [ "$gvm_needs_setup" -eq 1 ] && have_cmd gvm-check-setup; then
        mkdir -p "$LOG_DIR"
        info 'перевіряємо готовність GVM (gvm-check-setup)...'
        if _gvm_sudo gvm-check-setup > "$gvm_check_log" 2>&1; then
          chmod 600 "$gvm_check_log" 2>/dev/null || true
          ok "перевірка gvm-check-setup пройдена (журнал: $gvm_check_log)"
        else
          chmod 600 "$gvm_check_log" 2>/dev/null || true
          warn "gvm-check-setup повідомив про зауваження (деталі в $gvm_check_log)"
          local check_err=""
          check_err="$(grep -E 'ERROR:|FIX:' "$gvm_check_log" 2>/dev/null | head -n 4 || true)"
          if [ -n "$check_err" ]; then
            local check_line=""
            while IFS= read -r check_line; do
              [ -n "$check_line" ] && warn "  $check_line"
            done <<< "$check_err"
          fi
        fi
      fi

      # 5. Автоматичний запуск усіх сервісів GVM (notus-scanner, gvmd, ospd-openvas, за наявності gsad) без спливання браузера.
      local need_gvm_start=0
      if [ ! -S "$GVM_SOCKET" ] || { have_cmd gsad && ! ss -tln 2>/dev/null | grep -q ':9392 '; }; then
        need_gvm_start=1
      elif have_cmd systemctl && { ! systemctl is-active --quiet notus-scanner 2>/dev/null \
           || ! systemctl is-active --quiet ospd-openvas 2>/dev/null \
           || ! systemctl is-active --quiet gvmd 2>/dev/null \
           || { have_cmd gsad && ! systemctl is-active --quiet gsad 2>/dev/null; }; }; then
        need_gvm_start=1
      fi
      if [ "$need_gvm_start" -eq 1 ]; then
        mkdir -p "$LOG_DIR"
        info 'запускаємо GVM (служби notus-scanner, ospd-openvas, gvmd)...'
        local start_rc=0
        if have_cmd systemctl; then
          # meta-unit `postgresql` кластер не піднімає (Type=oneshot,
          # ExecStart=/bin/true, RemainAfterExit=on), тому піднімаємо реальні
          # unit-и кластерів на :5432 і чекаємо факт приймання з'єднань.
          local pg_unit=""
          while IFS= read -r pg_unit; do
            [ -n "$pg_unit" ] || continue
            _gvm_sudo systemctl start "$pg_unit" >/dev/null 2>&1 || true
          done <<< "$(_gvm_pg_units || true)"
          if ! _gvm_pg_ready; then
            _gvm_pg_start >/dev/null 2>&1 || true
          fi
          if ! _gvm_pg_ready; then
            warn "PostgreSQL :5432 не приймає з'єднання — gvmd не підключиться до БД (перевірка: pg_isready -h /var/run/postgresql -p 5432)"
          fi
          _gvm_sudo systemctl start redis-server@openvas mosquitto >/dev/null 2>&1 || true
          _gvm_sudo systemctl start notus-scanner ospd-openvas >/dev/null 2>&1 || true
          sleep 4
          _gvm_sudo systemctl start gvmd >/dev/null 2>&1 || true
          sleep 4
          if have_cmd gsad; then
            _gvm_sudo systemctl start gsad >/dev/null 2>&1 || true
          fi
        elif have_cmd gvm-start; then
          _gvm_sudo env -u SUDO_USER gvm-start > "$gvm_start_log" 2>&1 || start_rc=$?
        fi
        if [ "$start_rc" -ne 0 ] && [ -r "$gvm_start_log" ]; then
          warn "gvm-start завершився з кодом $start_rc (деталі в $gvm_start_log)"
        fi
        if [ ! -S "$GVM_SOCKET" ]; then
          wait_for 'GVM (gvmd)' "[ -S '$GVM_SOCKET' ]" "$gvm_start_wait" || true
        fi
      fi
      # Симлінк ospd.sock (Kali bug #8813) та права доступу до сокетів
      _gvm_sudo ln -sf /run/ospd/ospd-openvas.sock /run/ospd/ospd.sock >/dev/null 2>&1 || true
      _gvm_sudo ln -sf /run/ospd/ospd-openvas.sock /var/run/ospd/ospd.sock >/dev/null 2>&1 || true
      _gvm_sudo chmod 660 "$GVM_SOCKET" /run/ospd/ospd-openvas.sock /run/ospd/ospd.sock 2>/dev/null || true
    fi
  fi

  # 6. Права доступу до сокета для Request-Rider та синхронізація облікових даних.
  if [ -S "$GVM_SOCKET" ]; then
    if [ -f /var/log/gvm/ospd-openvas.log ]; then
      if tail -n 25 /var/log/gvm/ospd-openvas.log 2>/dev/null | grep -q "Loading VTs"; then
        info "GVM: OSPd OpenVAS завантажує базу NVT у пам'ять (~3-8 хв). Сканування перебуватиме на 0% до завершення кешування."
      fi
    fi
    if [ ! -r "$GVM_SOCKET" ] || [ ! -w "$GVM_SOCKET" ]; then
      _gvm_sudo chmod g+rw "$GVM_SOCKET" >/dev/null 2>&1 || true
    fi
    if [ -n "${GVM_PASSWORD:-}" ] && [ ! -f "$gvm_env_file" ]; then
      mkdir -p "$DATA_DIR"
      umask 077
      printf 'GVM_USER="%s"\nGVM_PASSWORD="%s"\n' "${GVM_USER:-admin}" "$GVM_PASSWORD" > "$gvm_env_file"
      chmod 600 "$gvm_env_file" 2>/dev/null || true
    elif [ -z "${GVM_PASSWORD:-}" ] && have_cmd runuser; then
      local existing_users
      existing_users="$(_gvm_sudo runuser -u _gvm -- gvmd --get-users 2>/dev/null || true)"
      if [ -z "$existing_users" ]; then
        local gen_pwd
        gen_pwd="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))' 2>/dev/null || openssl rand -base64 18 2>/dev/null || date +%s%N)"
        if _gvm_sudo runuser -u _gvm -- gvmd --create-user="${GVM_USER:-admin}" --password="$gen_pwd" >/dev/null 2>&1; then
          local admin_uuid=""
          admin_uuid="$(_gvm_sudo runuser -u _gvm -- gvmd --get-users --verbose 2>/dev/null | awk 'NR==1 {print $2}' || true)"
          if [ -n "$admin_uuid" ]; then
            _gvm_sudo runuser -u _gvm -- gvmd --modify-setting 78eceaec-3385-11ea-b237-28d24461215b --value "$admin_uuid" >/dev/null 2>&1 || true
          fi
          export GVM_USER="${GVM_USER:-admin}"
          export GVM_PASSWORD="$gen_pwd"
          mkdir -p "$DATA_DIR"
          umask 077
          printf 'GVM_USER="%s"\nGVM_PASSWORD="%s"\n' "$GVM_USER" "$GVM_PASSWORD" > "$gvm_env_file"
          chmod 600 "$gvm_env_file" 2>/dev/null || true
          ok "створено GVM-користувача $GVM_USER та збережено в $gvm_env_file"
        fi
      fi
    fi
    if [ -r "$GVM_SOCKET" ] && [ -w "$GVM_SOCKET" ]; then
      ok "GVM (gvmd) готовий ($GVM_SOCKET)"
    elif have_cmd sg && sg _gvm -c "test -r '$GVM_SOCKET' && test -w '$GVM_SOCKET'" >/dev/null 2>&1; then
      ok "GVM (gvmd) готовий ($GVM_SOCKET через групу _gvm)"
    else
      warn "GVM сокет $GVM_SOCKET існує, але немає прав rw для $cur_user (виконайте: sudo usermod -aG _gvm $cur_user && sudo chmod g+rw $GVM_SOCKET)"
    fi
    return 0
  fi

  if [ -r "$gvm_start_log" ]; then
    warn "GVM не запустився (деталі в $gvm_start_log та /var/log/gvm/gvmd.log)"
  fi
  skip 'GVM не запущено (виконайте: sudo gvm-setup && sudo gvm-start)'
}

ensure_msfdb() {
  step 'Metasploit DB (msfdb)'
  if [ "${RR_ENABLE_MSFDB:-0}" != "1" ] && ! have_cmd msfconsole; then
    skip 'Metasploit DB (msfdb) вимкнено (встановити/ініціалізувати: ./start.sh --install msfdb)'
    return 0
  fi
  if ! have_cmd msfconsole || ! have_cmd msfdb; then
    if [ "${RR_ENABLE_MSFDB:-0}" = "1" ] && [ "${RR_INSTALL_MSFDB:-0}" = "1" ]; then
      _install_optional_apt_pkg 'Metasploit Framework' metasploit-framework || true
    fi
    if ! have_cmd msfconsole || ! have_cmd msfdb; then
      skip 'msfconsole/msfdb не встановлено (опціонально для Metasploit db_import; встановити: ./start.sh --install msfdb)'
      return 0
    fi
  fi

  local msf_user_cfg="${HOME}/.msf4/database.yml"
  local msf_sys_cfg="/usr/share/metasploit-framework/config/database.yml"

  if [ -r "$msf_user_cfg" ] || [ -r "$msf_sys_cfg" ]; then
    ok 'Metasploit database.yml знайдено'
    return 0
  fi

  if [ "${RR_ENABLE_MSFDB:-0}" != "1" ]; then
    skip 'Metasploit DB (msfdb) пропущено за замовчуванням (RR_ENABLE_MSFDB=1 — ініціалізувати)'
    return 0
  fi

  _msf_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
      "$@"
    elif sudo -n true >/dev/null 2>&1; then
      sudo -n "$@"
    elif [ -t 0 ]; then
      sudo "$@"
    else
      return 1
    fi
  }

  if [ -e "$msf_sys_cfg" ]; then
    mkdir -p "${HOME}/.msf4"
    if _msf_sudo cp "$msf_sys_cfg" "$msf_user_cfg" >/dev/null 2>&1 \
       && _msf_sudo chown "$(id -un):$(id -gn)" "$msf_user_cfg" >/dev/null 2>&1 \
       && chmod 600 "$msf_user_cfg" >/dev/null 2>&1; then
      ok "скопійовано $msf_sys_cfg у $msf_user_cfg"
      return 0
    fi
    warn "Metasploit $msf_sys_cfg існує, але недоступний для $(id -un). Виконайте: sudo cp $msf_sys_cfg $msf_user_cfg && sudo chown $(id -un):$(id -gn) $msf_user_cfg && chmod 600 $msf_user_cfg"
    return 0
  fi

  info 'ініціалізуємо базу Metasploit (msfdb init)...'
  if _msf_sudo msfdb init >/dev/null 2>&1; then
    local src_cfg=""
    if _msf_sudo test -f "$msf_sys_cfg" 2>/dev/null; then
      src_cfg="$msf_sys_cfg"
    elif _msf_sudo test -f /root/.msf4/database.yml 2>/dev/null; then
      src_cfg="/root/.msf4/database.yml"
    fi
    if [ ! -r "$msf_user_cfg" ] && [ -n "$src_cfg" ]; then
      mkdir -p "${HOME}/.msf4"
      _msf_sudo cp "$src_cfg" "$msf_user_cfg" >/dev/null 2>&1 || true
      _msf_sudo chown "$(id -un):$(id -gn)" "$msf_user_cfg" >/dev/null 2>&1 || true
      chmod 600 "$msf_user_cfg" >/dev/null 2>&1 || true
    fi
    if [ -r "$msf_user_cfg" ] || [ -r "$msf_sys_cfg" ]; then
      ok 'Metasploit DB ініціалізовано'
      return 0
    fi
  fi

  warn 'Metasploit DB не ініціалізовано (виконайте один раз у терміналі: sudo msfdb init)'
}

ensure_ollama() {
  step 'Ollama (локальна LLM для AI-агента)'
  if [ "${RR_ENABLE_OLLAMA:-0}" != "1" ]; then
    if http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags"; then
      skip "Ollama уже слухає 127.0.0.1:$OLLAMA_PORT (автозапуск у профілі вимкнено)"
    else
      skip 'Ollama вимкнено (AI працює з хмарними провайдерами; встановити/запустити: ./start.sh --install ollama)'
    fi
    return 0
  fi

  local ollama_bin=""
  ollama_bin="$(_find_ollama_bin 2>/dev/null || true)"

  if [ -z "$ollama_bin" ]; then
    if [ "${RR_INSTALL_OLLAMA:-0}" != "1" ]; then
      warn 'Ollama не встановлено (встановити локально у ~/.local без root: ./start.sh --install ollama)'
      return 0
    fi
    local arch_raw arch_name tmp_arc url_base
    arch_raw="$(uname -m)"
    case "$arch_raw" in
      x86_64|amd64) arch_name='amd64' ;;
      aarch64|arm64) arch_name='arm64' ;;
      *) warn "Ollama: непідтримувана архітектура $arch_raw"; return 0 ;;
    esac
    url_base="https://ollama.com/download/ollama-linux-${arch_name}"
    mkdir -p "$HOME/.local"
    if have_cmd zstd && curl --fail --silent --head --location "${url_base}.tar.zst" >/dev/null 2>&1; then
      tmp_arc="/tmp/ollama-linux-${arch_name}.tar.zst"
      info "завантажуємо Ollama (${arch_name}) у $HOME/.local (без root)..."
      if curl -fSL -C - --retry 5 --retry-delay 2 -o "$tmp_arc" "${url_base}.tar.zst" \
         && tar --zstd -xf "$tmp_arc" -C "$HOME/.local"; then
        rm -f "$tmp_arc"
      else
        warn "не вдалося завантажити/розпакувати Ollama (${url_base}.tar.zst)"
        return 0
      fi
    else
      tmp_arc="/tmp/ollama-linux-${arch_name}.tgz"
      info "завантажуємо Ollama (${arch_name}.tgz) у $HOME/.local (без root)..."
      if curl -fSL -C - --retry 5 --retry-delay 2 -o "$tmp_arc" "${url_base}.tgz" \
         && tar -xzf "$tmp_arc" -C "$HOME/.local"; then
        rm -f "$tmp_arc"
      else
        warn "не вдалося завантажити/розпакувати Ollama (${url_base}.tgz)"
        return 0
      fi
    fi
    ollama_bin="$(_find_ollama_bin 2>/dev/null || true)"
    [ -n "$ollama_bin" ] || { warn 'бінарник ollama не знайдено після розпакування'; return 0; }
    ok "Ollama встановлено: $ollama_bin"
  fi

  if http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags"; then
    ok "Ollama уже працює на 127.0.0.1:$OLLAMA_PORT"
  else
    info "запускаємо Ollama на 127.0.0.1:$OLLAMA_PORT"
    OLLAMA_HOST="127.0.0.1:$OLLAMA_PORT" "$ollama_bin" serve >>"$LOG_DIR/ollama.log" 2>&1 &
    register_pid $! 'ollama'
    if ! wait_for 'Ollama' "curl -fsS http://127.0.0.1:$OLLAMA_PORT/api/tags" 30; then
      warn "Ollama не відповів за 30 с; деталі в $LOG_DIR/ollama.log"
      return 0
    fi
    ok "Ollama готовий: http://127.0.0.1:$OLLAMA_PORT"
  fi

  local model_count
  model_count="$("$ollama_bin" list 2>/dev/null | awk 'NR>1 && NF>0 {c++} END{print c+0}')"
  if [ "${model_count:-0}" -eq 0 ]; then
    info "моделей ще немає — для локального ReAct на 4 ГБ VRAM завантажте: $ollama_bin pull qwen2.5:3b (або llama3.2:3b)"
  else
    info "локальних моделей Ollama: $model_count (список: $ollama_bin list)"
  fi
}

# ─────────────────────────── Крок 8: engine ──────────────────────────

# build_engine_binary — зібрати engine у bin/, якщо його там немає або
# вихідники новіші за нього.
#
# Повертає 0, коли бінарник готовий, 1 — коли перебудова не вдалася.
# Окрема функція, а не=inline блок у `ensure_engine`, тому що її треба
# викликати ДО перевірки `/health` (див. нижче про порядок).
build_engine_binary() {
  mkdir -p "$BIN_DIR"
  if [ ! -x "$ENGINE_BINARY" ]; then
    info 'збираємо engine (перший раз — довго: завантаження модулів)'
    ( cd "$ENGINE_DIR" && go build -o "$ENGINE_BINARY" . ) || return 1
    return 0
  fi
  skip 'бінарник engine вже зібрано'
  # Складається з MAINTENANCE-розбіжностей: бінарник у bin/ може бути
  # старішим за вихідники, тому перебудовуємо, якщо є зміни.
  if [ -n "$(find "$ENGINE_DIR" -name '*.go' -newer "$ENGINE_BINARY" -print -quit 2>/dev/null)" ]; then
    info 'вихідники новіші за бінарник — перебудовуємо'
    ( cd "$ENGINE_DIR" && go build -o "$ENGINE_BINARY" . ) || return 1
  fi
  return 0
}

# engine_running_but_stale — рушій відповідає на /health, але бінарник у
# bin/` старіший за вихідники. Тобто запущений код не той, що в дереві.
#
# Порядок у `ensure_engine` — це і є дефект, який ця функція робить
# видимим. Перевірка «вихідники новіші за бінарник» стояла ПІСЛЯ
# `http_ok "$ENGINE_URL/health"` і раннього `return 0`, тому на живому
# стенді її не міг виконати жоден запуск: єдиний спосіб дістатися
# перебудови було вбити рушій, а `--restart` при цьому гасив увесь стек.
# Виміряно 2026-10-06: engine PID 143834 піднято о 13:53, бінарник зібрано
# о 13:07, 31 вихідний файл новіший — тобто оператор бачив UI, зібраний
# до правок, і «виправлення не працює».
engine_running_but_stale() {
  http_ok "$ENGINE_URL/health" || return 1
  [ -x "$ENGINE_BINARY" ] || return 1
  [ -n "$(find "$ENGINE_DIR" -name '*.go' -newer "$ENGINE_BINARY" -print -quit 2>/dev/null)" ]
}

ensure_engine() {
  step 'Go engine'

  # Перебудова йде ПЕРЕД перевіркою `/health`. Раніше вона була після
  # раннього `return 0`, тож на живому стенді не виконувалася ніколи —
  # див. `engine_running_but_stale`.
  if ! build_engine_binary; then
    die 'збірка/перебудова engine не вдалася'
  fi

  if http_ok "$ENGINE_URL/health"; then
    if engine_running_but_stale; then
      warn "engine на $ENGINE_URL працює з коду, зібраного ДО останніх правок."
      warn "Працює процес із попереднім бінарником, тому UI показує старе"
      warn "повідомлення про статус шаблонів. Застосувати зміни: ./start.sh --restart-engine"
    else
      ok "engine вже працює на $ENGINE_URL"
    fi
    return 0
  fi

  info "запускаємо engine на 127.0.0.1:$ENGINE_PORT, проксі на 127.0.0.1:$PROXY_PORT"
  (
    cd "$ENGINE_DIR"
    GOMEMLIMIT="${GOMEMLIMIT:-768MiB}" \
    GOGC="${GOGC:-50}" \
    GOMAXPROCS="${GOMAXPROCS:-4}" \
    PROXY_LISTEN_ADDR="127.0.0.1:$PROXY_PORT" \
    ENGINE_LISTEN_ADDR="127.0.0.1:$ENGINE_PORT" \
    RR_ACTIVE_BROWSER_URL="${RR_ACTIVE_BROWSER_URL:-$BROWSER_WORKER_URL}" \
    exec "$ENGINE_BINARY"
  ) >>"$LOG_DIR/engine.log" 2>&1 &
  register_pid $! 'engine'

  wait_for 'engine' "curl -fsS $ENGINE_URL/health" 60 \
    || die "engine не піднявся; деталі в $LOG_DIR/engine.log"
  ok "engine готовий: $ENGINE_URL (CA: $CA_DIR)"
}

# ─────────────────────── Крок 9: browser-worker ──────────────────────

start_browser_worker() {
  step 'browser-worker'
  if [ "${RR_ENABLE_BROWSER:-1}" != "1" ]; then
    skip 'browser-worker вимкнено (RR_ENABLE_BROWSER=1 — увімкнути)'
    return 0
  fi

  if http_ok "$BROWSER_WORKER_URL/health"; then
    ok "browser-worker уже працює на $BROWSER_WORKER_URL"
    return 0
  fi

  info "запускаємо browser-worker на 127.0.0.1:$WORKER_PORT"
  (
    cd "$WORKER_DIR"
    HOST=127.0.0.1 PORT="$WORKER_PORT" \
    exec "$WORKER_VENV_DIR/bin/python" worker.py
  ) >>"$LOG_DIR/browser-worker.log" 2>&1 &
  register_pid $! 'browser-worker'

  wait_for 'browser-worker' "curl -fsS $BROWSER_WORKER_URL/health" 60 \
    || die "browser-worker не піднявся; деталі в $LOG_DIR/browser-worker.log"
  ok "browser-worker готовий: $BROWSER_WORKER_URL"
}

# ───────────────────── Крок 10: міграції і Celery ────────────────────

run_django() { ( cd "$WEB_DIR" && exec "$VENV_DIR/bin/python" manage.py "$@" ); }

ensure_migrations() {
  step 'Міграції Django'
  # Пароль не друкується: у вивід потрапляє тільки те, чим око перевіряє
  # кластер, і жодного секрету.
  info "PostgreSQL ${POSTGRES_USER}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}"
  run_django migrate --noinput >>"$LOG_DIR/migrate.log" 2>&1 \
    || die "міграції не пройшли; деталі в $LOG_DIR/migrate.log"
  ok 'схема БД актуальна'
}

start_celery() {
  step 'Celery worker + споживач результатів engine'

  if ! _broker_path_enabled; then
    # Процесний runtime виконує workflow-граф у тому ж процесі, де вузол
    # опублікував би задачу, тому Celery і споживач результатів просто не
    # потрібні. Запускати їх «про всяк випадок» — це два процеси, які
    # тримають пам'ять і не роблять нічого.
    skip 'не потрібні для процесного runtime (WORKFLOW_CELERY_ENABLED=1 або WORKFLOW_ENGINE_BROKER_ENABLED=1 — брокерний шлях)'
    return 0
  fi

  if pgrep -f "celery -A core worker" >/dev/null 2>&1; then
    ok 'celery worker уже працює'
  else
    info 'запускаємо celery -A core worker'
    ( cd "$WEB_DIR" && exec "$VENV_DIR/bin/python" -m celery -A core worker --loglevel=info ) \
      >>"$LOG_DIR/celery.log" 2>&1 &
    register_pid $! 'celery'
  fi

  if pgrep -f "manage.py consume_engine_results" >/dev/null 2>&1; then
    ok 'споживач результатів engine вже працює'
  else
    # Саме цей процес читає відповідь движка і просить продовжити run.
    # Без нього workflow-вузол, що опублікував задачу, лишається у
    # стані waiting назавжди.
    info 'запускаємо manage.py consume_engine_results'
    ( cd "$WEB_DIR" && exec "$VENV_DIR/bin/python" manage.py consume_engine_results ) \
      >>"$LOG_DIR/engine-results.log" 2>&1 &
    register_pid $! 'engine-results'
  fi

  # Redis і Celery перевіряються окремо, бо це два різні збої. Redis
  # недоступний — Celery навіть не спробує підключитися. Celery, який
  # піднявся, але не дійшов до `ready`, не споживає жодного workflow
  # (наприклад, падає на неправильній схемі URL), і оператор дізнається
  # про це лише з порожнього Automation. Тому чекаємо на його власний
  # рядок готовності в журналі, а не на «процес десь існує».
  wait_for 'Redis' "redis-cli -p $REDIS_PORT ping" 15 \
    || die 'Redis не відповідає — Celery не може підключитися'

  if pgrep -f "celery -A core worker" >/dev/null 2>&1; then
    wait_for 'celery ready' "grep -qE 'ready\\.|Connected to redis' '$LOG_DIR/celery.log'" 60 \
      || die "celery не дійшов до ready за 60 с; деталі в $LOG_DIR/celery.log"
  fi
  ok 'брокер живий, Celery і споживач результатів запущені'
}

# ─────────────────── Крок 11: блок «Команды проверки» ────────────────

CHECK_NAMES=()
CHECK_RESULTS=()

record_check() {
  CHECK_NAMES+=("$1")
  CHECK_RESULTS+=("$2")
}

# node --check для інлайнового JavaScript: витягуємо інлайновий блок і
# перевіряємо синтаксис, бо сам index.html не є JS-файлом.
#
# Рецепт мусить брати саме HTML-рівень тегів, а не перший-липший `<script>` у
# файлі. Виміряно 2026-10-07 на поточній сторінці: наївний
# `re.findall(r"<script>(.*?)</script>")` стартує з літералу `<script>` усередині
# JS-шаблону генератора звіту (байт 608 482) і закінчується на справжньому
# `</script>` (байт 1 249 636), тобто витягнуті 641 146 байт починаються з
# обривка рядка `` ` reached the document as `` — і `node --check` падає з
# `SyntaxError: Unexpected identifier 'payload'` на **здоровому** файлі.
#
# Розмежування однозначне, бо сам проєкт забороняє писати літеральний закриваючий
# тег у коді, що формує звіт (він збирається з частин), а отже блоки, які JS
# будує як документ, не містять `</script>` узагалі: у файлі їх рівно два —
# вендорний `src` і справжній кінець інлайнового блоку. Тому блок відкриває
# `<script …>` у нульовому стовпці без `src` (тег із nonce), а закриває перший
# `</script>` у нульовому стовпці.
#
# Перевірено цим же способом на поточному файлі: 1 018 901 байт, 19 917 рядків,
# rc=0. AGENTS.md уже описує робочий рецепт саме так («враховує тег із nonce і
# перший `</script>` окремим рядком після нього») — код нижче це і є той рецепт.
check_inline_js() {
  local tmp
  tmp="$(mktemp -t rr-inline-XXXXXX.js)"
  "$VENV_DIR/bin/python" - "$ROOT_DIR/web/templates/lab/index.html" "$tmp" <<'PY'
import os, re, subprocess, sys

template_path = sys.argv[1]
base_dir = os.path.abspath(os.path.join(os.path.dirname(template_path), ".."))

def resolve_includes(text):
    def repl(m):
        p = os.path.join(base_dir, m.group(1))
        if os.path.exists(p):
            return open(p, encoding="utf-8").read()
        return ""
    cur = text
    while True:
        nxt = re.sub(r"\{%\s*include\s*[\x27\x22]([^\x27\x22]+)[\x27\x22]\s*%\}", repl, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur

raw_html = open(template_path, encoding="utf-8").read()
html = resolve_includes(raw_html)

opens = [m for m in re.finditer(r"^<script\b[^>]*>", html, re.M) if "src=" not in m.group(0)]
closes = [m for m in re.finditer(r"^</script>", html, re.M)]
if not opens or not closes:
    sys.exit("у шаблоні немає інлайнових <script> блоків")

out_file = sys.argv[2]
for idx, start in enumerate(opens):
    end = next((c for c in closes if c.start() > start.start()), None)
    if end is None:
        continue
    block = html[start.end():end.start()]
    if not block.strip():
        continue
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(block)
    res = subprocess.run(["node", "--check", out_file], capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(f"Script block {idx} syntax error:\n{res.stderr}\n")
        sys.exit(res.returncode)

sys.exit(0)
PY
  local rc=$?
  rm -f "$tmp"
  return $rc
}

run_checks() {
  step 'Перевірки (--check)'

  run_one() {
    local name="$1" dir="$2"
    shift 2
    printf '      %-34s ' "$name"
    local start=$SECONDS log
    log="$LOG_DIR/check-$(printf '%s' "$name" | tr -c 'a-zA-Z0-9' '-').log"
    if ( cd "$dir" && "$@" ) >"$log" 2>&1; then
      record_check "$name" 'PASS'
      printf '%sPASS%s  %ss\n' "$C_OK" "$C_OFF" "$((SECONDS - start))"
    else
      record_check "$name" 'FAIL'
      printf '%sFAIL%s  %ss  → %s\n' "$C_ERR" "$C_OFF" "$((SECONDS - start))" "$log"
    fi
  }

  # Django-команди запускаються з очищеним оточенням.
  #
  # Причина виміряна, а не припущена: `WORKFLOW_CELERY_ENABLED=1` або
  # `WORKFLOW_ENGINE_BROKER_ENABLED=1` у спадку переводять тести на
  # брокерний шлях, де publish і обробка результату живуть у різних
  # процесах, і вузол падає з `EngineTaskDeferred: engine task ... is
  # running outside the graph worker`. Той самий набір — 463 тести —
  # дає 58 errors і 3 failures з прапорцями та `OK (skipped=1)` без них.
  #
  # Перевірка має вимірювати документований дефолт незалежно від того, у
  # якому режимі оператор запустив стек, тому прапорці знімаються, а не
  # «наслідуються як є».
  django_clean() {
    env -u WORKFLOW_CELERY_ENABLED -u WORKFLOW_ENGINE_BROKER_ENABLED \
        "$VENV_DIR/bin/python" manage.py "$@"
  }

  # Порядок — від дешевого до дорогого: синтаксис і manage.py check
  # падають за секунди, а -race на engine рахує хвилинами.
  printf '      %-34s ' 'node --check (inline JS)'
  if ! have_cmd node; then
    record_check 'node --check (inline JS)' 'SKIP'
    printf '%sSKIP%s  %s\n' "$C_WARN" "$C_OFF" 'node не встановлено (встановіть nodejs для перевірки інлайнового JS)'
  elif check_inline_js >"$LOG_DIR/check-node.log" 2>&1; then
    record_check 'node --check (inline JS)' 'PASS'; printf '%sPASS%s\n' "$C_OK" "$C_OFF"
  else
    record_check 'node --check (inline JS)' 'FAIL'
    printf '%sFAIL%s  → %s\n' "$C_ERR" "$C_OFF" "$LOG_DIR/check-node.log"
  fi

  # `git diff --check` шукає конфліктні маркери й кінцеві пробіли в
  # змінах. Без репозиторію перевіряти нічого, тому це SKIP із причиною,
  # а не FAIL: червона позначка на перевірці, яка не залежить від коду,
  # змушує оператора шукати дефект там, де його немає.
  printf '      %-34s ' 'git diff --check'
  if ! git -C "$ROOT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    record_check 'git diff --check' 'SKIP'
    printf '%sSKIP%s  %s\n' "$C_WARN" "$C_OFF" "немає git-репозиторію (каталог .git відсутній)"
  elif git -C "$ROOT_DIR" diff --check >"$LOG_DIR/check-git.log" 2>&1; then
    record_check 'git diff --check' 'PASS'; printf '%sPASS%s\n' "$C_OK" "$C_OFF"
  else
    record_check 'git diff --check' 'FAIL'
    printf '%sFAIL%s  → %s\n' "$C_ERR" "$C_OFF" "$LOG_DIR/check-git.log"
  fi

  # Go-тести теж мають вимірювати документований дефолт, а не режим, у
  # якому оператор запустив стенд.
  #
  # Причина виміряна 2026-10-07 контрольним прогоном тих самих тестів з
  # тим самим деревом: без ключа брокера — `ok`, з ключем —
  # `FAIL: TestProcessTaskDeliveryPublishesBeforeAck`,
  # `FAIL: TestRedisConsumerTakesATaskInFlightAndAcksAfterTheResult`. Скрипт
  # експортує `RR_ENGINE_BROKER_KEY` (генерується раз на інсталяцію в
  # `data/run/broker_key`), тому `--check` вимірював «налаштований брокер»,
  # тоді як тести утверджують документовану сумісність — непідписані
  # envelope приймаються з гучним попередженням, а не відкидаються з
  # `BAD_SIGNATURE`. Перевірка, чий результат залежить від оточення
  # запуску, перевіркою не є.
  go_clean() {
    env -u RR_ENGINE_BROKER_KEY "$@"
  }

  run_one 'python manage.py check' "$WEB_DIR" \
    django_clean check
  run_one 'go test ./... -count=1' "$ENGINE_DIR" \
    go_clean go test -timeout 25m ./... -count=1
  run_one 'go test ./... -race' "$ENGINE_DIR" \
    go_clean go test -timeout 25m ./... -count=1 -race
  # `--noinput` тут не «заглушити запит», а необхідність: тестова база
  # створюється runner-ом і лишається після падіння, тому наступний
  # прогін питає «type yes to delete it». У скрипті немає TTY, і Django
  # падає з EOFError замість того, щоб пересоздати базу, яка за
  # визначенням є одноразовою.
  run_one 'python manage.py test' "$WEB_DIR" \
    django_clean test --noinput -v 2

  # Підсумок рахує FAIL, а SKIP — ні: пропущена перевірка не робить
  # зведення зеленим і не робить його червоним, вона окремо називає
  # себе причиною, щоб її не можна було сплутати з результатом.
  local failed=0 skipped=0 name result
  printf '\n'
  for i in "${!CHECK_NAMES[@]}"; do
    name="${CHECK_NAMES[$i]}"; result="${CHECK_RESULTS[$i]}"
    case "$result" in
      PASS) printf '      %-34s %s%s%s\n' "$name" "$C_OK" 'PASS' "$C_OFF" ;;
      SKIP) printf '      %-34s %s%s%s\n' "$name" "$C_WARN" 'SKIP' "$C_OFF"
            skipped=$((skipped + 1)) ;;
      *)    printf '      %-34s %s%s%s\n' "$name" "$C_ERR" 'FAIL' "$C_OFF"
            failed=$((failed + 1)) ;;
    esac
  done

  if [ "$failed" -gt 0 ]; then
    die "$failed з ${#CHECK_NAMES[@]} перевірок не пройшли; логи в $LOG_DIR/check-*.log"
  fi
  if [ "$skipped" -gt 0 ]; then
    ok "усі перевірки пройшли ($skipped пропущено з причиною вище)"
  else
    ok "усі ${#CHECK_NAMES[@]} перевірок пройшли"
  fi
}

# ───────────────────────── Зупинка стеку (--stop / --restart) ─────────
#
# Скільки часу даємо процесу на коректний вихід перед SIGKILL. 10 секунд —
# стільки ж, скільки дає `cleanup`, щоб поведінка «Ctrl+C» і «--stop» не
# відрізнялися в одному і тому ж сценарії.
STOP_GRACE_TICKS=20

# Стан процесу з /proc: `Z` — зомбі. Зомбі вже мертвий і лише чекає, поки
# його забере батько, тому `kill -0` на ньому вдається, а SIGKILL нічого
# не робить. Без цієї перевірки `--stop` друкував би «не завершився за 10 с»
# на процесі, який завершився ще до виклику.
_proc_state() {
  local stat
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  [ -n "$stat" ] || return 1
  stat="${stat##*) }"
  awk '{ print $1 }' <<<"$stat"
}

# Яким сигналом зупиняти сервіс.
#
# runserver і celery виходять з SIGINT коректно, а SIGTERM для них означає
# «померти без підчищення» — саме це вже написано в `cleanup`. У PostgreSQL
# значення протилежне: SIGINT — це fast shutdown (обриває транзакції й
# не чекає клієнтів), а SIGTERM — smart shutdown, який на занятому кластері
# не завершиться ніколи.
_stop_signal() {
  case "$1" in
    web|celery|postgres) printf 'INT' ;;
    *)                   printf 'TERM' ;;
  esac
}

# Нащадки PID, глибші — першими.
#
# Потрібно тому, що один PID — не достатньо. Виміряно 2026-09-30 на чистій
# інсталяції: Django `runserver` з autoreloader форкає дитину, `start.sh`
# реєструє `$!` батька, `kill` убиває батька — а дитина осиротіває з
# PPID=1, лишається слухати порт і далі відповідає 200. `--stop` при цьому
# друкував «зупинено», тобто повідомив про успіх, якого не було.
#
# Дерево збирається ОДИН раз, до вбивства: щойно батько помер, дитина
# переїжджає до init (PPID=1) і стає недосяжною через ланцюг PPID.
#
# Джерело PPID — /proc, а не `ps -o ppid= -p`: список процесів з `ps`
# обрізається, коли він великий, а в /proc воно читається поіменно.
_process_descendants() {
  local root="$1"
  local -a level=("$root") out=() next=()
  local -A parent=()
  local pid cpid ppid stat line

  # Знімок PPID один раз на весь обхід. Читати /proc окремо для кожного
  # PID на кожному рівні — це квадратична робота, а на машині з engine,
  # Django і браузером процесів достатньо, щоб це було помітно.
  for stat in /proc/[0-9]*/stat; do
    [ -r "$stat" ] || continue
    # comm у лапках може містити пробіли, тому PPID береться з хвоста
    # після останньої `) ` — інакше зміщені поля зсовуються.
    line="$(sed 's/^[0-9]* //; s/^.*) //' "$stat" 2>/dev/null)" || continue
    pid="${stat#/proc/}"; pid="${pid%/stat}"
    ppid="$(awk '{ print $2 }' <<<"$line")"
    [ -n "$ppid" ] && parent["$pid"]="$ppid"
  done

  while [ "${#level[@]}" -gt 0 ]; do
    next=()
    for pid in "${level[@]}"; do
      for cpid in "${!parent[@]}"; do
        [ "${parent[$cpid]}" = "$pid" ] || continue
        out+=("$cpid")
        next+=("$cpid")
      done
    done
    level=(${next[@]+"${next[@]}"})
  done
  [ "${#out[@]}" -gt 0 ] && printf '%s\n' "${out[@]}"
  return 0
}

# Зупиняє дерево процесу: спершу нащадки, потім корінь.
#
# Сигнал один і той самий для всього дерева, бо процес не має підсигналів —
# підсигнал ставиться всередині обробника. Після SIGKILL перевіряється
# кожен PID дерева, а не лише корінь.
_stop_tree() { # _stop_tree <pid> <сигнал> -> 0 усі зникли, 1 лишилися
  local pid="$1" sig="$2" i target alive pstate
  local -a tree=() descendants=()
  mapfile -t descendants < <(_process_descendants "$pid")
  if [ "${#descendants[@]}" -gt 0 ]; then
    tree=("${descendants[@]}")
  fi
  tree+=("$pid")

  for target in "${tree[@]}"; do
    kill -"$sig" "$target" 2>/dev/null || true
  done

  for (( i=0; i<STOP_GRACE_TICKS; i++ )); do
    local alive=0
    for target in "${tree[@]}"; do
      pstate="$(_proc_state "$target" 2>/dev/null)" || continue
      [ "$pstate" = Z ] && continue
      alive=1
    done
    [ "$alive" -eq 0 ] && return 0
    sleep 0.5
  done

  for target in "${tree[@]}"; do
    kill -KILL "$target" 2>/dev/null || true
  done
  for (( i=0; i<STOP_GRACE_TICKS; i++ )); do
    local alive=0
    for target in "${tree[@]}"; do
      pstate="$(_proc_state "$target" 2>/dev/null)" || continue
      [ "$pstate" = Z ] && continue
      alive=1
    done
    [ "$alive" -eq 0 ] && return 0
    sleep 0.5
  done
  return 1
}

# Зупиняє все, що записано у файлі стану, — і тільки це.
#
# Чому файл стану, а не пошук за портами: порт зайнятий і нашим engine, і
# чужим стендом, і за портом ці два випадки не відрізнити. Запис у файлі
# стану каже «цей PID підняв цей скрипт», а `starttime` каже «це досі той
# самий процес». Тому чужий стенд, піднятий вручну або іншою копією
# репозиторію, `--stop` не зачіпає навіть випадково.
# Перелік усього, що `--stop` зможе зупинити, у вигляді рядків
# `ім'я pid starttime cmdline`.
#
# Джерела два, і обидва є доказом приналежності:
#
#   1. PID-файли в data/ — цей каталог створює ensure_postgres /
#      ensure_redis / ensure_tor, і чужого кластера або чужого redis
#      тут бути не може. Крок не декоративний: виміряно 2026-09-30, запуск
#      впав на складанні engine,
#      `cleanup` спрацював, але STARTED_PIDS був порожній — і PostgreSQL
#      та Redis лишилися живими без жодного запису у файлі стану.
#   2. Рядки файлу стану — те, що записали попередні запуски.
#
# PID-файли йдуть ПЕРШИМИ, і це не порядок для краси: `stop_stack` читає
# перелік у зворотному порядку, тож web гаситься першим, а PostgreSQL —
# останнім, як у `cleanup`.
owned_processes() {
  local name path pid stime spec
  for spec in "postgres:$PGDATA/postmaster.pid" \
              "redis:$REDIS_DIR/redis.pid" \
              "tor:$DATA_DIR/tor/tor.pid"; do
    name="${spec%%:*}"; path="${spec#*:}"
    # Те, що вже є у файлі стані, двічі не обробляємо.
    if [ -f "$STATE_FILE" ] && grep -q "^$name[[:space:]]" "$STATE_FILE"; then
      continue
    fi
    pid="$(_pidfile_pid "$path")" || continue
    stime="$(_proc_starttime "$pid")" || continue
    printf '%s %s %s %s\n' "$name" "$pid" "$stime" "$(_proc_cmdline "$pid")"
  done
  if [ -f "$STATE_FILE" ]; then
    grep -v '^[[:space:]]*$' "$STATE_FILE" 2>/dev/null || true
  fi
}

# Перезапускає ТІЛЬКИ engine: перебудовує бінарник, гасить наш процес
# рушія, піднімає новий і чекає на /health.
#
# Навіщо окремо від `--restart`: зміни в engine не можуть підхопитися,
# поки працює процес зі старого бінарника, а `--restart` гасить увесь
# стек — разом із відкритими сесіями та будь-яким довгим сканом.
#
# Умова «це наш процес» та сама, що в `stop_stack`: запис у файлі стану
# ПЛЮС збіг starttime у /proc. Чужий стенд на тому самому порту не
# зачіпається — інакше прапорець, доданий для зручності, став би способом
# зупинити сусідню сесію.
restart_engine() {
  step 'Перезапуск engine'

  local pid stime recorded now_stime
  pid=''; recorded=''
  if [ -f "$STATE_FILE" ]; then
    read -r pid recorded < <(grep '^engine[[:space:]]' "$STATE_FILE" 2>/dev/null | head -1 | awk '{print $2, $3}') || true
  fi

  if ! build_engine_binary; then
    die 'перебудова engine не вдалася'
  fi

  if [ -z "$pid" ] || [ -z "$recorded" ]; then
    skip "engine не записаний у $STATE_FILE — перезапускати нічого"
    info "піднімаємо engine, якщо він ще не працює: ./start.sh"
    return 0
  fi

  now_stime="$(_proc_starttime "$pid" 2>/dev/null)" || now_stime=''
  if [ -z "$now_stime" ] || [ "$now_stime" != "$recorded" ]; then
    # Або процесу немає, або номер перероблений. У другому випадку PID
    # належить не нам, і вбивати його не можна ніколи.
    skip "engine (pid $pid) уже не працює або PID перероблено — зупиняти нічого"
  else
    # Діти engine — це дочірні процеси. SIGTERM кореню engine
    # передається їхньому контейнеру, але явне гасіння по дереву
    # (_stop_tree) прибирає і дочірні процеси, які інакше лишилися б
    # сиротами, займаючи CPU після перезапуску.
    info "зупиняємо engine (pid $pid) разом із його дочірніми процесами"
    _stop_tree "$pid" "$(_stop_signal engine)" \
      || warn "engine (pid $pid) не зупинився повністю — див. $LOG_DIR/engine.log"
  fi

  info "запускаємо engine на 127.0.0.1:$ENGINE_PORT, проксі на 127.0.0.1:$PROXY_PORT"
  (
    cd "$ENGINE_DIR"
    GOMEMLIMIT="${GOMEMLIMIT:-768MiB}" \
    GOGC="${GOGC:-50}" \
    GOMAXPROCS="${GOMAXPROCS:-4}" \
    PROXY_LISTEN_ADDR="127.0.0.1:$PROXY_PORT" \
    ENGINE_LISTEN_ADDR="127.0.0.1:$ENGINE_PORT" \
    RR_ACTIVE_BROWSER_URL="${RR_ACTIVE_BROWSER_URL:-$BROWSER_WORKER_URL}" \
    exec "$ENGINE_BINARY"
  ) >>"$LOG_DIR/engine.log" 2>&1 &
  register_pid $! 'engine'

  wait_for 'engine' "curl -fsS $ENGINE_URL/health" 60 \
    || die "engine не піднявся після перезапуску; деталі в $LOG_DIR/engine.log"
  ok "engine перезапущено: $ENGINE_URL (CA: $CA_DIR)"
}

# Зупиняє все, що повертає `owned_processes` — і тільки це.
#
# Чому не пошук за портами: порт зайнятий і нашим engine, і чужим
# стендом, і за портом ці два випадки не відрізнити. `starttime` каже
# «це досі той самий процес», тому чужий стенд, піднятий вручну або іншою
# копією репозиторію, `--stop` не зачіпає навіть випадково.
stop_stack() {
  local -a lines=() keep=()
  mapfile -t lines < <(owned_processes)

  if [ "${#lines[@]}" -eq 0 ]; then
    skip "немає ні файлу стану $STATE_FILE, ні pid-файлів у data/ — зупиняти нічого"
    return 0
  fi

  local i name pid stime cmdline sig pstate now_stime stopped=0
  local gone=0 reused=0 alive_after=0
  # Зворотний порядок: залежні процеси (web, engine-results, celery)
  # гасяться раніше тих, від яких вони залежать (engine, redis, postgres).
  for (( i=${#lines[@]}-1; i>=0; i-- )); do
    [ -n "${lines[$i]}" ] || continue
    read -r name pid stime cmdline <<<"${lines[$i]}"

    pstate="$(_proc_state "$pid" 2>/dev/null)" || pstate=''
    if [ -z "$pstate" ]; then
      skip "$name (pid $pid) — процесу немає"
      gone=$((gone + 1))
      continue
    fi
    if [ "$pstate" = 'Z' ]; then
      skip "$name (pid $pid) — процес уже мертвий (zombie)"
      gone=$((gone + 1))
      continue
    fi

    now_stime="$(_proc_starttime "$pid")" || now_stime=''
    if [ -z "$now_stime" ]; then
      # /proc читається для живого процесу, тому це не штатний стан.
      # Запис лишаємо: краще лишній запис у файлі, ніж забутий процес.
      warn "$name (pid $pid) — не вдалося прочитати /proc, запис лишаємо"
      keep+=("${lines[$i]}")
      continue
    fi
    if [ "$now_stime" != "$stime" ]; then
      # PID перероблений: наш процес помер, а номер уже займає хтось
      # інший. Убивати його не можна — це вже не наш стенд.
      warn "$name (pid $pid) — starttime не збігається, не чіпаємо: ${cmdline:-?}"
      reused=$((reused + 1))
      continue
    fi

    sig="$(_stop_signal "$name")"
    # Відмова в самому сигналі перевіряється ДО `_stop_tree`, бо вона
    # про права, а не про впертість. Без цієї окремої перевірки root-процес
    # дістав би «НЕ зупинено: живий навіть після SIGKILL» — а SIGKILL ми
    # навіть не надсилали, бо нам не дають права. Різниця між «не можемо»
    # і «не хоче» — не різниця у формулюванні.
    if ! kill -"$sig" "$pid" 2>/dev/null; then
      warn "$name (pid $pid) — не вдалося надіслати SIG$sig (запуск від root?)"
      keep+=("${lines[$i]}")
      continue
    fi
    if _stop_tree "$pid" "$sig"; then
      ok "$name (pid $pid) — зупинено сигналом SIG$sig"
      stopped=$((stopped + 1))
    elif _proc_state "$pid" >/dev/null 2>&1; then
      # Корінь живий навіть після SIGKILL по дереву. Рахувати його
      # зупиненим — пряма брехня: оператор потім побачить зайнятий порт
      # і не матиме жодного способу зрозуміти, чому `--stop` відповів
      # «зупинено». Запис лишаємо, щоб повторний `--stop` його догасив.
      warn "$name (pid $pid) — НЕ зупинено: живий навіть після SIGKILL"
      alive_after=$((alive_after + 1))
      keep+=("${lines[$i]}")
    else
      # Корінь зник, але в дереві лишився нащадок: це той самий випадок,
      # що й раніше, тільки тепер ми його бачимо, а не повідомляємо
      # про успіх.
      warn "$name — корінь зник, але нащадок лишився живий; запис лишаємо"
      alive_after=$((alive_after + 1))
      keep+=("${lines[$i]}")
    fi
  done

  # Вийнятки «зупинено», «немає процесу» і «PID перероблено» роблять запис
  # неактуальним. Лишаємо лише ті, з якими нічого не вдалося зробити, тож
  # наступний `--stop` спробує ще раз. Порожній файл видаляємо, а не
  # залишаємо мертвим.
  if [ "${#keep[@]}" -gt 0 ]; then
    printf '%s\n' "${keep[@]}" >"$STATE_FILE"
  else
    rm -f "$STATE_FILE"
  fi

  printf '\n'
  if [ "$stopped" -gt 0 ]; then
    ok "зупинено $stopped"
  fi
  if [ "$gone" -gt 0 ]; then
    skip "вже не працювали: $gone"
  fi
  if [ "$reused" -gt 0 ]; then
    warn "PID перероблено, залишено чужим: $reused"
  fi
  if [ "$alive_after" -gt 0 ]; then
    warn "НЕ зупинено $alive_after — живі й далі, записи лишилися у $STATE_FILE"
  fi
  # Окремий рядок про записи, з якими нічого не вийшло. Без нього
  # оператор бачить «не вдалося надіслати сигнал» угорі й жодної
  # підказки, що запис уцілів і наступний `--stop` спробує ще раз.
  # Рядок зник, коли з-під мутації M3 відновлювали лічильник
  # `alive_after` — знайдено ізольованим тестом 2026-09-30, після того
  # як два інші тести були зелені.
  if [ "${#keep[@]}" -gt 0 ]; then
    warn "записів лишилося у файлі стану: ${#keep[@]} (${STATE_FILE}) — наступний --stop спробує ще раз"
  fi
  printf '      %s\n' "Дані не видалялися: БД, логи, CA — у data/."
  printf '      %s\n' "Процеси, запущені вручну або іншою копією, --stop не чіпає."

  # Код виходу каже, чи стек зупинено повністю. 0 — усі записані процеси
  # або зупинено, або їх уже не було. Ненуль — лишався живий процес або
  # запис, який не вдалося опрацювати.
  [ "$alive_after" -eq 0 ] && [ "${#keep[@]}" -eq 0 ]
}

# ───────────────────────────── Збірка ───────────────────────────────

cleanup() {
  local status=$?
  trap - EXIT INT TERM

  if [ "${#STARTED_PIDS[@]}" -gt 0 ]; then
    printf '\n%sЗупиняємо те, що підняв цей скрипт:%s\n' "$C_DIM" "$C_OFF"
    local i sig
    # Зворотний порядок: залежні процеси гасимо першими.
    for (( i=${#STARTED_PIDS[@]}-1; i>=0; i-- )); do
      local pid="${STARTED_PIDS[$i]}" name="${STARTED_NAMES[$i]}"
      if kill -0 "$pid" 2>/dev/null; then
        # runserver і celery віддають SIGINT самому себе; SIGTERM для
        # них означає «померти без підчищення», а ми хочемо коректний вихід.
        sig="$(_stop_signal "$name")"
        # Дерево, а не один PID: Django runserver з autoreloader форкає
        # дитину, і kill по батьку лишав її осиротілою з живим портом.
        # Виміряно 2026-09-30 на чистій інсталяції — той самий дефект, що
        # був у `--stop`.
        if _stop_tree "$pid" "$sig"; then
          state_forget "$name"
          printf '      %s· %s (pid %s)%s\n' "$C_DIM" "$name" "$pid" "$C_OFF"
        else
          # Не брешемо: лишаємо запис, щоб наступний `--stop` догасив.
          printf '      %s! %s (pid %s) не зупинився%s\n' "$C_WARN" "$name" "$pid" "$C_OFF"
        fi
      fi
    done
  fi
  exit "$status"
}

print_gvm_summary() {
  if ss -tln 2>/dev/null | grep -q ':9392 '; then
    printf '  GVM     %s  (OpenVAS / Greenbone панель)\n' "$GVM_WEB_URL"
  elif [ -S "$GVM_SOCKET" ]; then
    printf '  GVM     %s  (gvmd активний: %s)\n' "$GVM_WEB_URL" "$GVM_SOCKET"
  else
    return 0
  fi
  if [ -n "${GVM_PASSWORD:-}" ]; then
    printf '          логін: %s  пароль: %s\n' "${GVM_USER:-admin}" "$GVM_PASSWORD"
  else
    printf '          логін: %s  пароль: (не задано; перевірте %s/gvm.env або GVM_PASSWORD)\n' "${GVM_USER:-admin}" "$DATA_DIR"
  fi
}

# ────────────────── Інтерактивний вибір компонентів ──────────────────
#
# Показується автоматично в інтерактивному терміналі (TTY), якщо не передано
# `--yes`/`-y`/`--non-interactive` (або `RR_NON_INTERACTIVE=1`). У пайпах / CI /
# неінтерактивних сесіях меню пропускається без очікування вводу.

_interactive_mark() {
  if [ "${1:-0}" = "1" ]; then
    printf '%s[x]%s' "$C_OK" "$C_OFF"
  else
    printf '%s[ ]%s' "$C_DIM" "$C_OFF"
  fi
}

_toggle_flag() {
  if [ "${1:-0}" = "1" ]; then
    printf '0'
  else
    printf '1'
  fi
}

_ollama_owned_by_stack() {
  local name pid stime cmdline now_stime
  while read -r name pid stime cmdline; do
    [ "${name:-}" = 'ollama' ] || continue
    now_stime="$(_proc_starttime "$pid" 2>/dev/null)" || now_stime=''
    [ -n "$now_stime" ] && [ "$now_stime" = "$stime" ] && return 0
  done < <(owned_processes)
  return 1
}

_probe_optional_statuses() {
  local browsers_root="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"

  if [ -x "$WORKER_VENV_DIR/bin/python" ] && ls "$browsers_root"/firefox-*/INSTALLATION_COMPLETE >/dev/null 2>&1; then
    _HAS_BROWSER=1
    if http_ok "$BROWSER_WORKER_URL/health"; then
      _ST_BROWSER="встановлено; слухає :$WORKER_PORT"
    else
      _ST_BROWSER='встановлено; зупинено'
    fi
  else
    _HAS_BROWSER=0
    _ST_BROWSER='НЕ встановлено (~400 МБ: venv + Playwright Firefox)'
  fi

  if ls "$browsers_root"/chromium-*/INSTALLATION_COMPLETE >/dev/null 2>&1; then
    _HAS_CHROMIUM=1
    _ST_CHROMIUM='встановлено'
  else
    _HAS_CHROMIUM=0
    _ST_CHROMIUM='НЕ встановлено (~920 МБ: Playwright Chromium)'
  fi

  if { [ -n "${RR_NUCLEI_BINARY:-}" ] && [ -x "${RR_NUCLEI_BINARY}" ]; } || [ -x "$BIN_DIR/nuclei" ] || have_cmd nuclei; then
    _HAS_NUCLEI=1
    _ST_NUCLEI='встановлено (CLI-сканер)'
  else
    _HAS_NUCLEI=0
    _ST_NUCLEI='НЕ встановлено (apt nuclei або bin/nuclei)'
  fi

  if [ -x "$BIN_DIR/httpx" ] || have_cmd httpx; then
    _HAS_HTTPX=1
    _ST_HTTPX='встановлено (CLI-утиліта)'
  else
    _HAS_HTTPX=0
    _ST_HTTPX='НЕ зібрано (збірка з engine/go.mod)'
  fi

  if ! have_cmd gvmd; then
    _HAS_GVM=0
    _ST_GVM='НЕ встановлено (apt gvm; ініціалізація 5–15 хв, ~1.7 ГБ RAM)'
  elif [ -S "$GVM_SOCKET" ] && { ! have_cmd gsad || ss -tln 2>/dev/null | grep -q ':9392 '; }; then
    _HAS_GVM=1
    _ST_GVM='встановлено; запущено'
  else
    _HAS_GVM=1
    _ST_GVM='встановлено; зупинено (~1.7 ГБ RAM при старті)'
  fi

  if have_cmd tor && ss -tln 2>/dev/null | grep -q ":$SOCKS_PORT "; then
    _HAS_TOR=1
    _ST_TOR="встановлено; слухає :$SOCKS_PORT"
  elif have_cmd tor; then
    _HAS_TOR=1
    _ST_TOR='встановлено; зупинено'
  else
    _HAS_TOR=0
    _ST_TOR='НЕ встановлено (apt tor)'
  fi

  if _find_ollama_bin >/dev/null 2>&1; then
    _HAS_OLLAMA=1
    if http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags"; then
      _OLLAMA_RUNNING=1
      if _ollama_owned_by_stack; then
        _ST_OLLAMA="встановлено; запущено start.sh :$OLLAMA_PORT"
      else
        _ST_OLLAMA="встановлено; зовнішній сервер :$OLLAMA_PORT (не від start.sh)"
      fi
    else
      _OLLAMA_RUNNING=0
      _ST_OLLAMA="встановлено; сервер зупинено (:$OLLAMA_PORT)"
    fi
  else
    _HAS_OLLAMA=0
    if http_ok "http://127.0.0.1:$OLLAMA_PORT/api/tags"; then
      _OLLAMA_RUNNING=1
      _ST_OLLAMA="зовнішній сервер :$OLLAMA_PORT (не від start.sh)"
    else
      _OLLAMA_RUNNING=0
      _ST_OLLAMA='НЕ встановлено (~1.4 ГБ у ~/.local без root)'
    fi
  fi

  if ! have_cmd msfconsole || ! have_cmd msfdb; then
    _HAS_MSF=0
    _ST_MSF='НЕ встановлено (apt metasploit-framework)'
  elif [ -r "${HOME}/.msf4/database.yml" ] || [ -r '/usr/share/metasploit-framework/config/database.yml' ]; then
    _HAS_MSF=1
    _ST_MSF='встановлено; БД налаштовано'
  else
    _HAS_MSF=1
    _ST_MSF='встановлено; потрібен msfdb init'
  fi

  if [ -x "$ROOT_DIR/request-rider-mcp/.venv/bin/python" ]; then
    _HAS_AGENTS=1
    _ST_AGENTS='встановлено (MCP venv готовий)'
  else
    _HAS_AGENTS=0
    _ST_AGENTS='НЕ встановлено (~61 МБ: request-rider-mcp/.venv)'
  fi
}

_pad_label() {
  # Bash `${#s}` рахує символи (а не байти UTF-8), тому кирилиця вирівнюється рівно.
  local label="$1" width="${2:-34}" pad
  pad=$((width - ${#label}))
  printf '%s' "$label"
  [ "$pad" -gt 0 ] && printf '%*s' "$pad" ''
}

print_deps_overview() {
  _probe_optional_statuses
  printf '\n%s=== Карта залежностей Request-Rider (що з чим пов'\''язано) ===%s\n\n' "$C_STEP" "$C_OFF"
  printf '  %sЯДРО (обов'\''язкове для запуску):%s\n' "$C_OK" "$C_OFF"
  printf '    • PostgreSQL (:%s) — база проєктів, трафіку, знахідок та пам'\''яті агента\n' "$POSTGRES_PORT"
  printf '    • Redis (:%s) — черга задач Celery для Automation / Workflows\n' "$REDIS_PORT"
  printf '    • Go engine (:%s / proxy :%s) — MITM-проксі, Repeater, Intruder, активний/пасивний сканер, статичний краулер\n' "$ENGINE_PORT" "$PROXY_PORT"
  printf '    • Django UI (:%s) — веб-інтерфейс та REST API\n\n' "$RUNSERVER_PORT"

  printf '  %sОПЦІОНАЛЬНІ ЗАЛЕЖНОСТІ (клієнт керує встановленням та запуском):%s\n' "$C_STEP" "$C_OFF"
  printf '  Профіль: %s\n\n' "$STARTUP_CONF"

  _dep_block() {
    local key="$1" flag="$2" title="$3" status="$4" link="$5" fallback="$6"
    printf '    %s %-10s %s  %s(%s)%s\n' \
      "$(_interactive_mark "$flag")" "$key" "$title" "$C_DIM" "$status" "$C_OFF"
    printf '      %sЗв'\''язок:%s %s\n' "$C_DIM" "$C_OFF" "$link"
    printf '      %sБез неї:%s %s\n' "$C_DIM" "$C_OFF" "$fallback"
  }

  _dep_block 'browser' "$RR_ENABLE_BROWSER" 'Playwright + Firefox + Browser Worker' "$_ST_BROWSER" \
    'Target (браузерний краулер SPA/JS, форма-режим, живий перегляд), AI (браузерні інструменти browser_*)' \
    'статичний Go-краулер, проксі, Repeater, Intruder, Scanner, OSINT та AI працюють повністю'
  _dep_block 'chromium' "$RR_INSTALL_CHROMIUM" 'Playwright Chromium (додатковий рушій)' "$_ST_CHROMIUM" \
    'Target (вибір Chromium замість Firefox), CDP DOM Sinks аналіз, E2E тести' \
    'браузерний краулер працює на Firefox (економія ~920 МБ диска)'
  _dep_block 'nuclei' "$RR_ENABLE_NUCLEI" 'Nuclei (YAML-шаблонний сканер)' "$_ST_NUCLEI" \
    'Scanner → Nuclei (шаблони CVE, misconfig, експозиції) та інструменти AI-агента' \
    'вбудований активний Go-сканер (SQLi, XSS, CRLF, SSRF, URL Override) та пасивний сканер працюють'
  _dep_block 'httpx' "$RR_ENABLE_HTTPX" 'ProjectDiscovery httpx (з engine/go.mod)' "$_ST_HTTPX" \
    'OSINT (HTTP-зондування знайдених піддоменів, заголовки, технології) та перевірка живих хостів' \
    'швидкий старт без компіляції Go-бінарника httpx; проксі, Repeater і UI працюють'
  _dep_block 'gvm' "$RR_ENABLE_GVM" 'OpenVAS / GVM (мережевий CVE-сканер)' "$_ST_GVM" \
    'Scanner → OpenVAS / GVM (мережевий аудит хостів/портів, синхронізація у Project Hub → Network Hosts)' \
    'економія ~1.7 ГБ RAM і 5–15 хв ініціалізації; веб-сканери Request-Rider працюють без нього'
  _dep_block 'tor' "$RR_ROUTE_VIA_TOR" 'Tor SOCKS5h (анонімний маршрут виходу)' "$_ST_TOR" \
    'Proxy → Route / Tor (маршрутизація вихідного трафіку engine через Tor без DNS-витоків, NEWNYM, kill switch)' \
    'трафік іде напряму або через ваш зовнішній проксі; пакет tor у систему не ставиться'
  _dep_block 'ollama' "$RR_ENABLE_OLLAMA" 'Ollama (локальна LLM на 127.0.0.1:11434)' "$_ST_OLLAMA" \
    'AI → Ollama (local): локальний чат та автономний ReAct-агент (qwen2.5:3b / llama3.2:3b) без API-ключів' \
    'AI працює через хмарні провайдери (Gemini, OpenAI, Claude, OpenRouter, Groq, Mistral)'
  _dep_block 'msfdb' "$RR_ENABLE_MSFDB" 'Metasploit DB (msfdb)' "$_ST_MSF" \
    'Експорт/імпорт знахідок у Metasploit (db_import) зі Scanner та Project Hub' \
    'усі сканери та експорти HTML/JSON/XML працюють без обмежень'
  _dep_block 'agents' "$RR_ENABLE_AGENTS_ENV" 'Агентське оточення (MCP-сервер + 550+ Skills)' "$_ST_AGENTS" \
    'AI (інструменти skills_list/skills_read) та зовнішні IDE-агенти через request-rider-mcp' \
    'вбудований AI-чат і базові інструменти працюють без зовнішнього MCP-сервера'

  printf '\n  %sШвидкі команди керування:%s\n' "$C_OK" "$C_OFF"
  printf '    ./start.sh --install gvm             встановити, налаштувати й запустити OpenVAS / GVM\n'
  printf '    ./start.sh --install nuclei,tor      додати Nuclei та Tor і зберегти у профіль\n'
  printf '    ./start.sh --install ollama          встановити локальну Ollama у ~/.local (без root) і запустити\n'
  printf '    ./start.sh --enable <comp[,...]>     увімкнути компонент(и) у збереженому профілі\n'
  printf '    ./start.sh --disable <comp[,...]>    вимкнути компонент(и) у збереженому профілі\n'
  printf '    ./start.sh --interactive             відкрити інтерактивний майстер вибору компонентів\n\n'
}

_apply_component_flag() {
  local mode="$1" comp="$2" val
  case "$mode" in
    enable|install) val=1 ;;
    disable) val=0 ;;
    *) die "внутрішня помилка режиму: $mode" ;;
  esac

  case "$comp" in
    browser|playwright)
      RR_ENABLE_BROWSER="$val"
      if [ "$val" = "0" ]; then
        RR_INSTALL_CHROMIUM=0
      fi
      ;;
    chromium)
      RR_INSTALL_CHROMIUM="$val"
      if [ "$val" = "1" ]; then
        RR_ENABLE_BROWSER=1
      fi
      ;;
    nuclei)
      RR_ENABLE_NUCLEI="$val"
      if [ "$mode" = "install" ]; then
        RR_INSTALL_NUCLEI=1
      fi
      ;;
    httpx)
      RR_ENABLE_HTTPX="$val"
      ;;
    gvm|openvas)
      RR_ENABLE_GVM="$val"
      if [ "$val" = "1" ]; then
        RR_SKIP_GVM=0
        if [ "$mode" = "install" ]; then
          RR_INSTALL_GVM=1
        fi
      fi
      ;;
    tor)
      RR_ROUTE_VIA_TOR="$val"
      if [ "$val" = "0" ]; then
        unset ROUTE_ADDRESS 2>/dev/null || true
      elif [ "$mode" = "install" ]; then
        RR_INSTALL_TOR=1
      fi
      ;;
    ollama)
      RR_ENABLE_OLLAMA="$val"
      if [ "$mode" = "install" ]; then
        RR_INSTALL_OLLAMA=1
      fi
      ;;
    msfdb|metasploit)
      RR_ENABLE_MSFDB="$val"
      if [ "$mode" = "install" ]; then
        RR_INSTALL_MSFDB=1
      fi
      ;;
    agents|mcp)
      RR_ENABLE_AGENTS_ENV="$val"
      ;;
    all)
      local c
      for c in browser chromium nuclei httpx gvm tor ollama msfdb agents; do
        _apply_component_flag "$mode" "$c"
      done
      ;;
    *)
      printf 'start.sh: невідомий компонент "%s"\n' "$comp" >&2
      printf 'Доступні: browser, chromium, nuclei, httpx, gvm, tor, ollama, msfdb, agents, all\n' >&2
      exit 2
      ;;
  esac
}

apply_component_list() {
  local mode="$1" raw_list="$2" item
  local normalized
  normalized="$(printf '%s' "$raw_list" | tr ',;' '  ' | tr 'A-Z' 'a-z')"
  for item in $normalized; do
    [ -n "$item" ] || continue
    _apply_component_flag "$mode" "$item"
  done
  export RR_ENABLE_BROWSER RR_INSTALL_CHROMIUM RR_ENABLE_NUCLEI RR_ENABLE_HTTPX \
    RR_ENABLE_GVM RR_SKIP_GVM RR_ROUTE_VIA_TOR RR_ENABLE_OLLAMA RR_ENABLE_MSFDB \
    RR_ENABLE_AGENTS_ENV RR_INSTALL_NUCLEI RR_INSTALL_GVM RR_INSTALL_TOR \
    RR_INSTALL_OLLAMA RR_INSTALL_MSFDB
}

confirm_missing_installs() {
  _probe_optional_statuses
  local missing_desc=() missing_keys=()

  if [ "$RR_ENABLE_BROWSER" = "1" ] && [ "$_HAS_BROWSER" -eq 0 ]; then
    missing_keys+=('browser')
    missing_desc+=('Browser Worker + Playwright Firefox (venv + ~400 МБ)')
  fi
  if [ "$RR_INSTALL_CHROMIUM" = "1" ] && [ "$_HAS_CHROMIUM" -eq 0 ]; then
    missing_keys+=('chromium')
    missing_desc+=('Playwright Chromium (~920 МБ)')
  fi
  if [ "$RR_ENABLE_NUCLEI" = "1" ] && [ "$_HAS_NUCLEI" -eq 0 ]; then
    missing_keys+=('nuclei')
    missing_desc+=('Nuclei (системний пакет apt nuclei)')
  fi
  if [ "$RR_ENABLE_HTTPX" = "1" ] && [ "$_HAS_HTTPX" -eq 0 ]; then
    missing_keys+=('httpx')
    missing_desc+=('httpx (збірка з engine/go.mod)')
  fi
  if [ "$RR_ENABLE_GVM" = "1" ] && [ "$_HAS_GVM" -eq 0 ]; then
    missing_keys+=('gvm')
    missing_desc+=('OpenVAS / GVM (системний пакет apt gvm + gvm-setup, ~1.7 ГБ RAM)')
  fi
  if [ "$RR_ROUTE_VIA_TOR" = "1" ] && [ "$_HAS_TOR" -eq 0 ]; then
    missing_keys+=('tor')
    missing_desc+=('Tor (системний пакет apt tor)')
  fi
  if [ "$RR_ENABLE_OLLAMA" = "1" ] && [ "$_HAS_OLLAMA" -eq 0 ] && [ "${RR_INSTALL_OLLAMA:-0}" != "1" ]; then
    missing_keys+=('ollama')
    missing_desc+=("Ollama: встановити (~1.4 ГБ у ~/.local без root) та запустити сервер 127.0.0.1:$OLLAMA_PORT")
  fi
  if [ "$RR_ENABLE_MSFDB" = "1" ] && [ "$_HAS_MSF" -eq 0 ]; then
    missing_keys+=('msfdb')
    missing_desc+=('Metasploit Framework (системний пакет apt metasploit-framework)')
  fi
  if [ "$RR_ENABLE_AGENTS_ENV" = "1" ] && [ "$_HAS_AGENTS" -eq 0 ]; then
    missing_keys+=('agents')
    missing_desc+=('Агентське оточення MCP (venv ~61 МБ)')
  fi

  if [ "${#missing_keys[@]}" -eq 0 ]; then
    return 0
  fi

  printf '\n%s[00] Підтвердження встановлення відсутніх залежностей%s\n' "$C_WARN" "$C_OFF"
  printf '      Обрані компоненти ще НЕ встановлено у цій системі:\n'
  local item
  for item in "${missing_desc[@]}"; do
    printf '        • %s\n' "$item"
  done
  printf '\n      %s[Y]%s — встановити й запустити  |  %s[n]%s — пропустити ці компоненти зараз  |  %s[b]%s — повернутися до меню\n' \
    "$C_OK" "$C_OFF" "$C_WARN" "$C_OFF" "$C_STEP" "$C_OFF"
  printf '      Встановити? [Y/n/b]: '

  local ans=""
  if ! IFS= read -r ans; then
    ans='n'
  fi
  ans="$(printf '%s' "$ans" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  case "$ans" in
    b|back)
      return 2
      ;;
    n|no)
      local k
      for k in "${missing_keys[@]}"; do
        _apply_component_flag disable "$k"
      done
      info 'Відсутні залежності пропущено. Пізніше будь-яку з них можна встановити командою: ./start.sh --install <компонент>'
      return 0
      ;;
    ''|y|yes)
      local k
      for k in "${missing_keys[@]}"; do
        case "$k" in
          nuclei) RR_INSTALL_NUCLEI=1 ;;
          gvm)    RR_INSTALL_GVM=1 ;;
          tor)    RR_INSTALL_TOR=1 ;;
          ollama) RR_INSTALL_OLLAMA=1 ;;
          msfdb)  RR_INSTALL_MSFDB=1 ;;
        esac
      done
      return 0
      ;;
    *)
      warn "невідома відповідь '$ans' — повертаємося до меню"
      return 2
      ;;
  esac
}

confirm_ollama_prompt() {
  local user_chose="${1:-0}"
  _probe_optional_statuses

  local prompt_msg="" default_yes=0
  if [ "$user_chose" -eq 0 ] && [ "$FIRST_RUN" -eq 1 ] && [ "${RR_ENABLE_OLLAMA:-0}" = "0" ]; then
    if [ "$_HAS_OLLAMA" -eq 0 ] && [ "${_OLLAMA_RUNNING:-0}" -eq 0 ]; then
      prompt_msg="Ollama не встановлено. Встановити (~1.4 ГБ у ~/.local без root) та запустити сервер 127.0.0.1:$OLLAMA_PORT?"
      default_yes=0
    elif [ "$_HAS_OLLAMA" -eq 1 ] && [ "${_OLLAMA_RUNNING:-0}" -eq 0 ]; then
      prompt_msg="Ollama встановлено, але сервер зупинено. Запустити ollama serve на 127.0.0.1:$OLLAMA_PORT?"
      default_yes=0
    elif [ "${_OLLAMA_RUNNING:-0}" -eq 1 ] && ! _ollama_owned_by_stack; then
      prompt_msg="На 127.0.0.1:$OLLAMA_PORT уже працює зовнішній сервер Ollama (запущений НЕ start.sh). Увімкнути автозапуск Ollama у профілі?"
      default_yes=0
    fi
  elif [ "${RR_ENABLE_OLLAMA:-0}" = "1" ] && [ "$_HAS_OLLAMA" -eq 1 ] && [ "${_OLLAMA_RUNNING:-0}" -eq 0 ]; then
    prompt_msg="Запустити сервер Ollama (ollama serve на 127.0.0.1:$OLLAMA_PORT)?"
    default_yes=1
  fi

  [ -n "$prompt_msg" ] || return 0

  printf '\n%s[00] Підтвердження Ollama (127.0.0.1:%s)%s\n' "$C_STEP" "$OLLAMA_PORT" "$C_OFF"
  printf '      %s\n' "$prompt_msg"
  if [ "$default_yes" -eq 1 ]; then
    printf '      [Y/n/b]: '
  else
    printf '      [y/N/b]: '
  fi

  local ans=""
  if ! IFS= read -r ans; then
    ans='n'
  fi
  ans="$(printf '%s' "$ans" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

  case "$ans" in
    b|back)
      return 2
      ;;
    y|yes)
      RR_ENABLE_OLLAMA=1
      [ "$_HAS_OLLAMA" -eq 0 ] && RR_INSTALL_OLLAMA=1
      return 0
      ;;
    n|no)
      RR_ENABLE_OLLAMA=0
      RR_INSTALL_OLLAMA=0
      return 0
      ;;
    '')
      if [ "$default_yes" -eq 1 ]; then
        RR_ENABLE_OLLAMA=1
      else
        RR_ENABLE_OLLAMA=0
        RR_INSTALL_OLLAMA=0
      fi
      return 0
      ;;
    *)
      warn "невідома відповідь '$ans' — повертаємося до меню"
      return 2
      ;;
  esac
}

prompt_startup_options() {
  if [ "$RUN_NON_INTERACTIVE" -eq 1 ]; then
    return 0
  fi
  if [ "$RUN_FORCE_INTERACTIVE" -ne 1 ] && { [ ! -t 0 ] || [ ! -t 1 ]; }; then
    return 0
  fi

  _probe_optional_statuses

  local choice token ollama_user_chose=0
  while true; do
    if [ "$FIRST_RUN" -eq 1 ]; then
      printf '\n%s[00] Перший запуск — гнучке налаштування залежностей Request-Rider%s\n' "$C_STEP" "$C_OFF"
      printf '      %sВибір збережеться у %s. Будь-що можна додати пізніше: ./start.sh --install <компонент>%s\n' \
        "$C_DIM" "$STARTUP_CONF" "$C_OFF"
    else
      printf '\n%s[00] Інтерактивний вибір компонентів запуску%s\n' "$C_STEP" "$C_OFF"
      printf '      %sЗбережений профіль: %s%s\n' "$C_DIM" "$STARTUP_CONF" "$C_OFF"
    fi
    printf '      %sЯдро (запускається завжди): PostgreSQL, Redis, Go engine, Django UI%s\n\n' "$C_DIM" "$C_OFF"

    printf '      [1] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_BROWSER")" \
      "$(_pad_label 'Playwright + Firefox (Browser)' 34)" "$C_DIM" "$_ST_BROWSER" "$C_OFF"
    printf '          %s↳ Target (браузерний краулер SPA/JS) + AI browser_* інструменти%s\n' "$C_DIM" "$C_OFF"

    printf '      [2] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_INSTALL_CHROMIUM")" \
      "$(_pad_label 'Playwright Chromium' 34)" "$C_DIM" "$_ST_CHROMIUM" "$C_OFF"
    printf '          %s↳ Альтернативний рушій у Target + CDP DOM Sinks / E2E%s\n' "$C_DIM" "$C_OFF"

    printf '      [3] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_NUCLEI")" \
      "$(_pad_label 'Nuclei (YAML-сканер)' 34)" "$C_DIM" "$_ST_NUCLEI" "$C_OFF"
    printf '          %s↳ Scanner → Nuclei (шаблони CVE/misconfig; без нього працює Go-сканер)%s\n' "$C_DIM" "$C_OFF"

    printf '      [4] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_HTTPX")" \
      "$(_pad_label 'ProjectDiscovery httpx' 34)" "$C_DIM" "$_ST_HTTPX" "$C_OFF"
    printf '          %s↳ OSINT (HTTP-зондування піддоменів, заголовки, технології)%s\n' "$C_DIM" "$C_OFF"

    printf '      [5] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_GVM")" \
      "$(_pad_label 'OpenVAS / GVM сканер' 34)" "$C_DIM" "$_ST_GVM" "$C_OFF"
    printf '          %s↳ Scanner → OpenVAS/GVM + Project Hub Network Hosts (важкий сервіс)%s\n' "$C_DIM" "$C_OFF"

    printf '      [6] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ROUTE_VIA_TOR")" \
      "$(_pad_label 'Tor маршрутизація виходу' 34)" "$C_DIM" "$_ST_TOR" "$C_OFF"
    printf '          %s↳ Proxy → Route/Tor (вихідний трафік через SOCKS5h, NEWNYM, kill switch)%s\n' "$C_DIM" "$C_OFF"

    printf '      [7] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_OLLAMA")" \
      "$(_pad_label 'Ollama (локальна AI LLM)' 34)" "$C_DIM" "$_ST_OLLAMA" "$C_OFF"
    printf '          %s↳ AI → Ollama (local): локальний ReAct-агент без хмарних API-ключів%s\n' "$C_DIM" "$C_OFF"

    printf '      [8] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_MSFDB")" \
      "$(_pad_label 'Metasploit DB (msfdb)' 34)" "$C_DIM" "$_ST_MSF" "$C_OFF"
    printf '          %s↳ Експорт/імпорт знахідок у Metasploit (db_import)%s\n' "$C_DIM" "$C_OFF"

    printf '      [9] %s %s %s(%s)%s\n' \
      "$(_interactive_mark "$RR_ENABLE_AGENTS_ENV")" \
      "$(_pad_label 'Агентське оточення (MCP)' 34)" "$C_DIM" "$_ST_AGENTS" "$C_OFF"
    printf '          %s↳ AI Skills (550+ методологій) + зовнішній FastMCP сервер%s\n' "$C_DIM" "$C_OFF"

    printf '      [10] %s %s %s(go test -race, Django, node)%s\n' \
      "$(_interactive_mark "$RUN_CHECK")" \
      "$(_pad_label 'Перевірки після старту (--check)' 33)" "$C_DIM" "$C_OFF"

    printf '\n      %sEnter%s — старт  |  %s1-10%s — перемкнути  |  %sd/?%s — деталі зв'\''язків  |  %sa%s — усе  |  %sm%s — тільки ядро  |  %sw%s — зберегти  |  %sq%s — вихід\n' \
      "$C_OK" "$C_OFF" "$C_STEP" "$C_OFF" "$C_STEP" "$C_OFF" "$C_STEP" "$C_OFF" "$C_STEP" "$C_OFF" "$C_STEP" "$C_OFF" "$C_WARN" "$C_OFF"
    printf '      Вибір: '

    if ! IFS= read -r choice; then
      printf '\n'
      break
    fi

    # Прибираємо пробіли на краях і переводимо коми в пробіли.
    choice="$(printf '%s' "$choice" | tr ',' ' ' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"

    if [ -z "$choice" ] || [ "$choice" = 's' ] || [ "$choice" = 'start' ] || [ "$choice" = 'run' ]; then
      local confirm_rc=0
      confirm_ollama_prompt "$ollama_user_chose" || confirm_rc=$?
      if [ "$confirm_rc" -eq 2 ]; then
        continue
      fi
      confirm_rc=0
      confirm_missing_installs || confirm_rc=$?
      if [ "$confirm_rc" -eq 2 ]; then
        continue
      fi
      break
    fi

    case "$choice" in
      q|quit|exit)
        info 'Запуск скасовано користувачем.'
        trap - EXIT INT TERM
        exit 0
        ;;
      d|deps|\?|help)
        print_deps_overview
        continue
        ;;
      w|save)
        _save_startup_conf
        ok "Профіль збережено у $STARTUP_CONF (запуск не виконувався)."
        trap - EXIT INT TERM
        exit 0
        ;;
      a|all)
        RR_ENABLE_BROWSER=1
        RR_INSTALL_CHROMIUM=1
        RR_ENABLE_NUCLEI=1
        RR_ENABLE_HTTPX=1
        RR_ENABLE_GVM=1
        RR_SKIP_GVM=0
        RR_ROUTE_VIA_TOR=1
        RR_ENABLE_OLLAMA=1
        ollama_user_chose=1
        RR_ENABLE_MSFDB=1
        RR_ENABLE_AGENTS_ENV=1
        continue
        ;;
      m|min|core)
        RR_ENABLE_BROWSER=0
        RR_INSTALL_CHROMIUM=0
        RR_ENABLE_NUCLEI=0
        RR_ENABLE_HTTPX=0
        RR_ENABLE_GVM=0
        RR_ROUTE_VIA_TOR=0
        unset ROUTE_ADDRESS 2>/dev/null || true
        RR_ENABLE_OLLAMA=0
        RR_INSTALL_OLLAMA=0
        ollama_user_chose=1
        RR_ENABLE_MSFDB=0
        RR_ENABLE_AGENTS_ENV=0
        RUN_CHECK=0
        continue
        ;;
    esac

    local unknown=0
    for token in $choice; do
      case "$token" in
        1)
          RR_ENABLE_BROWSER="$(_toggle_flag "$RR_ENABLE_BROWSER")"
          if [ "$RR_ENABLE_BROWSER" = "0" ]; then RR_INSTALL_CHROMIUM=0; fi
          ;;
        2)
          RR_INSTALL_CHROMIUM="$(_toggle_flag "$RR_INSTALL_CHROMIUM")"
          if [ "$RR_INSTALL_CHROMIUM" = "1" ]; then RR_ENABLE_BROWSER=1; fi
          ;;
        3)
          RR_ENABLE_NUCLEI="$(_toggle_flag "$RR_ENABLE_NUCLEI")"
          ;;
        4)
          RR_ENABLE_HTTPX="$(_toggle_flag "$RR_ENABLE_HTTPX")"
          ;;
        5)
          RR_ENABLE_GVM="$(_toggle_flag "$RR_ENABLE_GVM")"
          if [ "$RR_ENABLE_GVM" = "1" ]; then RR_SKIP_GVM=0; fi
          ;;
        6)
          RR_ROUTE_VIA_TOR="$(_toggle_flag "$RR_ROUTE_VIA_TOR")"
          if [ "$RR_ROUTE_VIA_TOR" = "0" ]; then unset ROUTE_ADDRESS 2>/dev/null || true; fi
          ;;
        7)
          RR_ENABLE_OLLAMA="$(_toggle_flag "$RR_ENABLE_OLLAMA")"
          [ "$RR_ENABLE_OLLAMA" = "0" ] && RR_INSTALL_OLLAMA=0
          ollama_user_chose=1
          ;;
        8)
          RR_ENABLE_MSFDB="$(_toggle_flag "$RR_ENABLE_MSFDB")"
          ;;
        9)
          RR_ENABLE_AGENTS_ENV="$(_toggle_flag "$RR_ENABLE_AGENTS_ENV")"
          ;;
        10)
          RUN_CHECK="$(_toggle_flag "$RUN_CHECK")"
          ;;
        *)
          unknown=1
          warn "невідомий пункт: '$token' (доступні: 1-10, d/?, a, m, w, q або Enter)"
          ;;
      esac
    done
    [ "$unknown" -eq 0 ] || true
  done

  export RR_ENABLE_BROWSER RR_INSTALL_CHROMIUM RR_ENABLE_NUCLEI RR_ENABLE_HTTPX \
    RR_ENABLE_GVM RR_SKIP_GVM RR_ROUTE_VIA_TOR RR_ENABLE_OLLAMA RR_ENABLE_MSFDB \
    RR_ENABLE_AGENTS_ENV RR_INSTALL_NUCLEI RR_INSTALL_GVM RR_INSTALL_TOR \
    RR_INSTALL_OLLAMA RR_INSTALL_MSFDB

  _save_startup_conf

  local enabled=()
  [ "$RR_ENABLE_BROWSER" = "1" ] && enabled+=('Browser+Firefox')
  [ "$RR_INSTALL_CHROMIUM" = "1" ] && enabled+=('Chromium')
  [ "$RR_ENABLE_NUCLEI" = "1" ] && enabled+=('Nuclei')
  [ "$RR_ENABLE_HTTPX" = "1" ] && enabled+=('httpx')
  [ "$RR_ENABLE_GVM" = "1" ] && enabled+=('GVM/OpenVAS')
  [ "$RR_ROUTE_VIA_TOR" = "1" ] && enabled+=('Tor')
  [ "$RR_ENABLE_OLLAMA" = "1" ] && enabled+=('Ollama')
  [ "$RR_ENABLE_MSFDB" = "1" ] && enabled+=('msfdb')
  [ "$RR_ENABLE_AGENTS_ENV" = "1" ] && enabled+=('MCP/Agents')
  [ "$RUN_CHECK" = "1" ] && enabled+=('--check')

  if [ "${#enabled[@]}" -eq 0 ]; then
    ok "Обрано профіль: тільки ядро (збережено у $STARTUP_CONF)"
  else
    ok "Обрано профіль: ядро + ${enabled[*]} (збережено у $STARTUP_CONF)"
  fi
}

run_install_components() {
  local raw_list="$1" item normalized
  apply_component_list install "$raw_list"
  _save_startup_conf
  ok "Профіль оновлено у $STARTUP_CONF — встановлюємо й запускаємо: $raw_list"

  normalized="$(printf '%s' "$raw_list" | tr ',;' '  ' | tr 'A-Z' 'a-z')"
  local ran_browser=0 ran_chromium=0 ran_nuclei=0 ran_httpx=0 ran_gvm=0 ran_tor=0 ran_ollama=0 ran_msfdb=0 ran_agents=0
  for item in $normalized; do
    case "$item" in
      browser|playwright) ran_browser=1 ;;
      chromium)           ran_browser=1; ran_chromium=1 ;;
      nuclei)             ran_nuclei=1 ;;
      httpx)              ran_httpx=1 ;;
      gvm|openvas)        ran_gvm=1 ;;
      tor)                ran_tor=1 ;;
      ollama)             ran_ollama=1 ;;
      msfdb|metasploit)   ran_msfdb=1 ;;
      agents|mcp)         ran_agents=1 ;;
      all)
        ran_browser=1; ran_chromium=1; ran_nuclei=1; ran_httpx=1
        ran_gvm=1; ran_tor=1; ran_ollama=1; ran_msfdb=1; ran_agents=1
        ;;
    esac
  done

  if [ "$ran_browser" -eq 1 ]; then
    ensure_worker_venv
    ensure_playwright_browser
    if [ "$ran_chromium" -eq 1 ]; then ensure_playwright_chromium; fi
    start_browser_worker
  fi
  if [ "$ran_httpx" -eq 1 ]; then ensure_go; ensure_httpx; fi
  if [ "$ran_nuclei" -eq 1 ]; then ensure_nuclei; fi
  if [ "$ran_tor" -eq 1 ]; then ensure_tor; fi
  if [ "$ran_gvm" -eq 1 ]; then ensure_gvm; fi
  if [ "$ran_ollama" -eq 1 ]; then ensure_ollama; fi
  if [ "$ran_msfdb" -eq 1 ]; then ensure_msfdb; fi
  if [ "$ran_agents" -eq 1 ]; then ensure_agents_env; fi

  print_status
  if [ "$ran_gvm" -eq 1 ]; then print_gvm_summary; fi
  ok 'Готово! Обрані залежності встановлено та налаштовано.'
}

main() {
  mkdir -p "$LOG_DIR"
  trap cleanup EXIT INT TERM

  # --stop не запускає нічого, тому банер з адресами піднятого стеку тут
  # брехня: після нього не буде жодного рядка про працюючий сервіс.
  if [ "$RUN_STOP_ONLY" -eq 1 ]; then
    if [ "$RUN_CHECK" -eq 1 ]; then
      printf 'start.sh: --stop не сумісний з --check — перевірки пропущено\n' >&2
    fi
    step 'Зупинка стеку'
    local stop_rc=0
    stop_stack || stop_rc=$?
    trap - EXIT INT TERM
    exit "$stop_rc"
  fi

  if [ "$RUN_DEPS_ONLY" -eq 1 ]; then
    print_deps_overview
    trap - EXIT INT TERM
    exit 0
  fi

  if [ -n "$RUN_ENABLE_LIST" ] || [ -n "$RUN_DISABLE_LIST" ]; then
    if [ -n "$RUN_ENABLE_LIST" ]; then apply_component_list enable "$RUN_ENABLE_LIST"; fi
    if [ -n "$RUN_DISABLE_LIST" ]; then apply_component_list disable "$RUN_DISABLE_LIST"; fi
    _save_startup_conf
    ok "Оновлено збережений профіль: $STARTUP_CONF"
    if [ -z "$RUN_INSTALL_LIST" ]; then
      print_deps_overview
      trap - EXIT INT TERM
      exit 0
    fi
  fi

  if [ -n "$RUN_INSTALL_LIST" ]; then
    print_banner
    run_install_components "$RUN_INSTALL_LIST"
    trap - EXIT INT TERM
    exit 0
  fi

  print_banner

  # --restart = --stop + звичайний запуск. Саме в такому порядку: кроки
  # ensure_* перевіряють «вже працює — не чіпаю», тому без зупинки
  # рестарт перейменувався б у повторний запуск поверх старого стеку.
  # --restart-engine не сумісний з --stop/--restart: перший перезапускає
  # один сервіс, другий гасить увесь стенд, і разом вони означали б
  # «зупини все, потім підніми тільки engine» — тобто стенд, у якому
  # web, postgres і redis мертві. Це не те, що просили.
  if [ "$RUN_RESTART_ENGINE" -eq 1 ] \
     && { [ "$RUN_STOP_ONLY" -eq 1 ] || [ "$RUN_RESTART" -eq 1 ] || [ "$RUN_STATUS_ONLY" -eq 1 ]; }; then
    printf 'start.sh: --restart-engine не поєднується з --stop/--restart/--status\n' >&2
    exit 2
  fi

  # --restart-engine = перебудувати й перезапустити лише engine, решту
  # стенду не чіпаючи. Виконується після банера, бо оператор має бачити
  # адреси того стенду, у якому це відбувається.
  if [ "$RUN_RESTART_ENGINE" -eq 1 ]; then
    restart_engine
    print_status
    printf '  UI      http://127.0.0.1:%s (engine перезапущено, решта стенду не чіпали)\n\n' \
      "$RUNSERVER_PORT"
    # Рушій живий і має бути живий далі: EXIT-ловушка `cleanup` на
    # виході згасила б саме те, що щойно підняли.
    trap - EXIT INT TERM
    return 0
  fi

  if [ "$RUN_RESTART" -eq 1 ]; then
    step 'Зупинка перед рестартом'
    # Не зупинилося — не зупиняємо рестарт: наступні кроки самі скажуть
    # про кожен зайнятий порт, а мовчазно зупинитися на півдорозі —
    # це стан, у якому оператор не розуміє, що відбувається.
    stop_stack || warn 'деякі процеси лишилися живими — див. рядок вище'
  fi

  if [ "$RUN_STATUS_ONLY" -eq 1 ]; then
    print_status
    trap - EXIT INT TERM
    exit 0
  fi

  prompt_startup_options

  ensure_packages
  ensure_ca_trusted
  ensure_go
  ensure_web_venv
  harden_service_log_permissions
  harden_run_secret_permissions
  ensure_worker_venv
  ensure_agents_env
  ensure_playwright_browser
  # Chromium для Playwright не входить у `ensure_playwright_browser` (та функція ставить
  # лише Firefox), але контактирує з тією ж кешем і тим самим венв. Ставимо окремо,
  # щоб `./start.sh` фактично гарантував наявність усіх runtime-ів браузерного режиму.
  ensure_playwright_chromium
  ensure_httpx
  ensure_nuclei
  ensure_postgres
  ensure_redis
  ensure_tor
  ensure_gvm
  ensure_msfdb
  ensure_ollama
  ensure_engine
  start_browser_worker
  ensure_migrations
  start_celery

  if [ "$RUN_CHECK" -eq 1 ]; then
    run_checks
  else
    step 'Перевірки'
    skip 'не запускалися (--check — прогнати блок «Команды проверки»)'
  fi

  # runserver запускається ДО таблиці стану, і таблиця друкується після
  # його готовності. Інакше вона показує `web DOWN` на той самій секунді,
  # коли скрипт уже повідомляє «стек піднято» і просить відкрити саме цей
  # URL: Django вже відповідає 200, а оператор бачить суперечність і не
  # має підстав вірити жодному рядку таблиці.
  # Якщо web уже відповідає, другий runserver не потрібен: engine і
  # browser-worker перевіряються рівно так (див. вище), а web був єдиним
  # без такої перевірки — і падав на «That port is already in use», коли
  # оператор уже мав стенд відкритим у іншому терміналі. Виміряно
  # 2026-09-29: блок перевірок при цьому повністю зелений, тобто падіння
  # було не в коді, а в кроці підйому після нього.
  if http_ok "http://127.0.0.1:$RUNSERVER_PORT/"; then
    ok "web уже працює на http://127.0.0.1:$RUNSERVER_PORT"
    print_ascii_logo
    printf '\n%s✓ Стек піднято%s\n' "$C_OK" "$C_OFF"
    print_status
    printf '  UI      http://127.0.0.1:%s\n' "$RUNSERVER_PORT"
    print_gvm_summary
    printf '  журнали %s\n\n' "$LOG_DIR"
    # Скрипт завершується, а стенд — ні. Trap-и знімаються саме тут: у цьому
    # сценарії запускається не все, а лише те, чого бракувало (engine або
    # browser-worker), і EXIT-ловушка `cleanup` на виході гасила ровно те, що
    # цей запуск щойно підняв.
    #
    # Виміряно 2026-09-30: стенд із живим web і мертвим browser-worker, тобто
    # рівно той стан, заради якого оператор і запускає скрипт. Вивід був
    # такий:
    #
    #     ✓ browser-worker готовий: http://127.0.0.1:8090
    #     ...
    #     Зупиняємо те, що підняв цей скрипт:
    #           · browser-worker (pid 430146)
    #
    # за секунду `./start.sh --status` знову показував `browser-worker DOWN`, і
    # оператор знову отримував `[Errno 111] Connection refused` від gateway.
    # Тобто документований «єдиний вхід» не умів лагодити частково упавший
    # стенд: він піднімав сервіс і сам же його прибивав.
    #
    # Права на `--stop`/`--restart` цим не віднімаються: `register_pid` уже
    # записав pid і starttime у `data/stack.state`, тому `stop_stack` знайде й
    # гаситиме саме ці процеси — за тими самими правилами, що й у звичайному
    # режимі.
    trap - EXIT INT TERM
    return 0
  fi

  info "запускаємо Django UI на 127.0.0.1:$RUNSERVER_PORT"
  if [ -S "$GVM_SOCKET" ] && { [ ! -r "$GVM_SOCKET" ] || [ ! -w "$GVM_SOCKET" ]; } && have_cmd sg && sg _gvm -c "test -r '$GVM_SOCKET' && test -w '$GVM_SOCKET'" >/dev/null 2>&1; then
    ( cd "$WEB_DIR" && exec sg _gvm -c "exec \"$VENV_DIR/bin/python\" manage.py runserver \"127.0.0.1:$RUNSERVER_PORT\"" ) &
  else
    ( cd "$WEB_DIR" && exec "$VENV_DIR/bin/python" manage.py runserver "127.0.0.1:$RUNSERVER_PORT" ) &
  fi
  local web_pid=$!
  register_pid "$web_pid" 'web'
  wait_for 'web' "curl -fsS http://127.0.0.1:$RUNSERVER_PORT/" 90 \
    || die "Django не відповів за 90 с; деталі в $LOG_DIR/migrate.log і вивід нижче"

  print_ascii_logo
  printf '\n%s✓ Стек піднято%s\n' "$C_OK" "$C_OFF"
  print_status
  printf '  UI      http://127.0.0.1:%s\n' "$RUNSERVER_PORT"
  print_gvm_summary
  printf '  журнали %s\n' "$LOG_DIR"
  printf '  Ctrl+C зупиняє engine, browser-worker, Celery, споживач і web.\n\n'

  # runserver лишається на передньому плані: це єдиний процес, який
  # зупиняє Ctrl+C, і оператор бачить його журнал прямо в терміналі.
  wait "$web_pid"
}

main "$@"
