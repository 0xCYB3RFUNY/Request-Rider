# Confidence / FP-фільтрація

Оцінка впевненості знаходжень (true positive) та фільтрація false positives
у сканері Request-Rider.

## 1. Проблема

Сканер повідомляв `27 CRITICAL → 1 REAL = 96% FP`: з 27 знаходжень з рівнем
CRITICAL лише 1 виявлялося реальним. Звіт забивався шумом, і оператор не міг
швидко відсіяти хибні спрацювання.

## 2. Рішення — поле Confidence (0-100)

Кожне знаходження `Finding` тепер має поле `Confidence int` (JSON: `confidence`),
що оцінює наскільки ймовірно знаходження є true positive.

Поле доповнює `Severity` та `Tier`:
- `Severity` — наскільки поганий дефект, якщо реальний.
- `Tier` — що саме було продемонстровано (`verified` / `potential` / `public_by_design`).
- `Confidence` — наскільки докази підтримують твердження.

### 2.1. Значення за замовчуванням (з tier)

| Tier | Default Confidence | Пояснення |
|---|---|---|
| `verified` | 90 | Обмін продемонстрував вплив |
| `potential` | 55 | Патерн реальний, вплив не доведено |
| `public_by_design` | 20 | Значення опубліковано навмисне |

### 2.2. Явне задання

Детектор може передати `Spec.Confidence` (1–100). Значення понад 100 обмежується
до 100. Якщо 0 — береться default з tier.

### 2.3. Фільтрація

Оператор може фільтрувати знаходження за порогом Confidence (наприклад, ≥ 70),
щоб зосередитися на ймовірно реальних проблемах.

---

## 3. Реалізація

- `engine/pkg/active/severity.go`:
  - `Spec.Confidence int` — опціональне поле.
  - `Finding.Confidence int` — поле звіту (JSON `confidence`).
  - `tierConfidence` — мапа default-значень за tier.
  - `resolveConfidence(spec Spec) int` — вибір значення.
  - `NewFinding` встановлює `Confidence: resolveConfidence(spec)`.
- `engine/pkg/active/severity_test.go`:
  - `TestNewFindingCarriesTierDefaultConfidence` — default-значення за tier.
  - `TestNewFindingHonoursExplicitConfidence` — явне значення та обмеження до 100.

---

## 4. Запуск тестів

```bash
cd /home/kali/Desktop/DevBackUp-29.10/engine
go test ./pkg/active/ -count=1 -run 'Confidence'
```

Очікуваний результат: `2 passed`.

---

## 5. Наступні кроки

- Покращення зручності MCP (`request-rider-mcp/README.md`, `scanner_preset`,
  повторне використання SSE) — за чекпойнтом.
