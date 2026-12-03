# T-020 §11–§12: аудит зависимостей, образов и лицензий

Дата: 2026-12-03. Инструменты запускались только во временных контейнерах или через `uvx`/`npm` (решение
владельца, D-024 п. 6) и в NULLTRACE не встроены. Образы передавались сканеру через `docker save` — Docker
socket в контейнер сканера не пробрасывался.

## 1. Инструменты и базы уязвимостей

| Инструмент | Версия | Запуск | База / источник |
|---|---|---|---|
| pip-audit | 2.9.0 | `uvx --from pip-audit==2.9.0 pip-audit --strict --no-deps --disable-pip -r <uv export> --vulnerability-service osv` | OSV (онлайн, на момент запуска 2026-12-03) |
| npm audit | npm 11.21.3 (Node 26.14.0) | `npm audit` в `frontend/` (по `package-lock.json`) | GitHub Advisory Database (онлайн) |
| Trivy | 0.68.2, образ `aquasec/trivy@sha256:05d0126976bdedcd0782a0336f77832dbea1c81b9cc5e4b3a5ea5d2ec863aca7` | `docker run --rm --user 0 --cap-drop ALL --security-opt no-new-privileges ... image --input <tar> --scanners vuln --severity HIGH,CRITICAL` | Vulnerability DB v2 от 2026-12-03 13:06 UTC; Java DB v1 от 2026-12-03 01:02 UTC |

## 2. Зависимости приложений

| Набор | Пакетов (включая dev) | Результат |
|---|---|---|
| backend (`uv.lock`, все группы) | 38 | No known vulnerabilities found |
| lab-runner (`uv.lock`, все группы) | 13 | No known vulnerabilities found |
| training-app (`uv.lock`, все группы) | 30 | No known vulnerabilities found |
| frontend (`package-lock.json`, prod 11 + dev 276) | 286 | 0 (info 0, low 0, moderate 0, high 0, critical 0) |

В CI дополнительно: `npm audit --audit-level=high` (job frontend), Gitleaks (job secrets-scan).

## 3. Образы: первичное сканирование и исправление

Первичное сканирование собранных образов (базы по digest из T-010, без обновлений ОС):

| Образ | ОС | HIGH/CRITICAL | Из них с доступным исправлением |
|---|---|---|---|
| nulltrace-backend | Debian 13.8 | 54 | 1 (`libzstd1`) |
| nulltrace-lab-runner | Debian 13.8 | 54 | 1 |
| nulltrace-training-app | Debian 13.8 | 54 | 1 |
| nulltrace-frontend | Alpine 3.23.4 | 71 (1 CRITICAL — brotli) | 71 |
| nulltrace-zap | Alpine 3.24.4 | 9 (openssl, busybox) | 9 |

Причина: закреплённые digest совпадают с текущими тегами upstream, т. е. upstream ещё не выпустил пересобранные
образы (`nginx-unprivileged:1.29-alpine` — ветка 1.29 больше не пересобирается, остаётся Alpine 3.23.4). Смена
тега не решает задачу: в `nginx-unprivileged:stable-alpine` (1.30.6, Alpine 3.24.2) — 33 исправимые находки,
включая CVE самого nginx; в `mainline-alpine` (1.31.7) — 27.

**Исправление (D-024 п. 5):** в runtime-стадии всех образов поверх закреплённой базы устанавливаются обновления
безопасности ОС — `apt-get upgrade` (Debian) и `apk upgrade --no-cache` (Alpine: frontend, ZAP). Версии nginx,
ZAP, Python, Temurin не меняются (nginx 1.29.8 и Temurin 17.0.21.1 не из репозиториев дистрибутива и
обновлением не затрагиваются).

Повторное сканирование итоговых образов:

| Образ | HIGH/CRITICAL | С доступным исправлением |
|---|---|---|
| nulltrace-frontend | **0** | 0 |
| nulltrace-zap | **0** | 0 (включая Java-библиотеки ZAP) |
| nulltrace-backend | 53 | **0** |
| nulltrace-lab-runner | 53 | **0** |
| nulltrace-training-app | 53 | **0** |

## 4. Оставшиеся находки Debian (исправления нет) — оценка применимости

Статус в Debian: `affected` (исправление не выпущено) или `fix_deferred`. Это пакеты базового образа
`python:3.12-slim`; одни и те же 53 записи (13 уникальных CVE) во всех трёх Python-образах.

| CVE (пакет) | Суть | Применимость к NULLTRACE |
|---|---|---|
| CVE-2026-76642, -78408, -78409, -78410 (util-linux: mount, nsenter, login, bsdutils, libmount и др.) | обход ограничений `mount`/`nsenter` | **не применимо**: утилиты не вызываются; процессы без capabilities, `no-new-privileges`, не root — монтирование и смена пространств имён невозможны |
| CVE-2026-54369 (libacl1) | обход по символьным ссылкам в функциях ACL | **не применимо**: ACL не используются, привилегированных процессов нет, корневая ФС read-only |
| CVE-2025-69720 (ncurses) | переполнение буфера | **не применимо**: терминальные интерфейсы (curses, readline) сервисами не используются |
| CVE-2026-119373, -119374 (libsqlite3-0: FTS5) | DoS / выполнение кода через FTS5 | **не применимо**: FTS5 не используется (поиск по коду — нет `fts5`), SQL-запросы статические (SQLAlchemy), файл БД создаёт только приложение |
| CVE-2026-119379 (libsqlite3-0: session changesets) | выполнение кода через changeset | **не применимо**: расширение session не используется и модулем `sqlite3` Python не предоставляется |
| CVE-2026-107494, -124709 (openssl: QUIC) | DoS в обработке QUIC | **не применимо**: QUIC/HTTP/3 не используется; TLS в сервисах не используется вовсе |
| CVE-2026-16742 (libsystemd0, libudev1: systemd-homed) | локальное повышение привилегий | **не применимо**: systemd в контейнерах не работает |
| CVE-2026-9538 (perl-base: Archive-Tar) | DoS на заголовке tar | **не применимо**: perl во время работы не вызывается |

Вывод: применимых HIGH/CRITICAL без исправления нет; применимых с исправлением нет (исправлены обновлением ОС).
Блокеров релиза по §11 не выявлено. Это инженерная оценка по описаниям CVE и фактическому использованию
компонентов (не формальный анализ эксплуатируемости). Ограничение: CPython как приложение и пакеты Python внутри
образов Trivy проверяет по своим базам; зависимости Python и npm дополнительно проверены pip-audit и npm audit.

## 5. CVE nginx 1.30.6, найденные в альтернативном теге, — применимость к конфигурации

В `stable-alpine` найдены CVE самого nginx (исправлены в 1.30.7). Используемая 1.29.8 Trivy по ним не
сопоставляется (пакет из репозитория nginx.org). Независимо от версии все шесть зависят от функций, которые
в `frontend/nginx.conf` и основном `nginx.conf` образа **не используются**: mail proxy, HTTP/2, HTTP/3/QUIC,
`listen ... ssl` (TLS), SSI/`mirror` с переменными в имени upstream. Конфигурация: HTTP/1.1 на 8080, `proxy_pass`
на фиксированный `backend:8000`, без `load_module`. Рекомендация (не блокер): при выпуске пересобранного образа
поддерживаемой ветки — обновить базу по процедуре `docs/ENVIRONMENT.md` §10.

## 6. Лицензии и SBOM

- Лицензия проекта — Apache-2.0 (`LICENSE`, выбор владельца; текст — канонический, SHA-256
  `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4`).
- Сторонние компоненты, LGPL-условия `fpdf2`, происхождение и контрольные суммы шрифтов — `THIRD_PARTY_NOTICES.md`.
- SBOM CycloneDX 1.6 (Trivy) итоговых образов: `docs/release/sbom/nulltrace-{backend,frontend,lab-runner,
  training-app,zap}.cdx.json` (114, 71, 90, 104, 111 компонентов); npm-зависимости bundle frontend — CycloneDX 1.5
  (`npm sbom --omit dev`), `nulltrace-frontend-npm.cdx.json`. SBOM относится к конкретной локальной сборке
  2026-12-03: версии пакетов ОС зависят от даты сборки (обновления ОС при сборке).
- Несовместимых с Apache-2.0 условий для распространения исходного кода NULLTRACE не выявлено: GPL-компоненты
  присутствуют только как отдельные программы базовых образов ОС, LGPL-3.0 `fpdf2` — немодифицированная
  динамически импортируемая библиотека. **Не является юридическим заключением.**
