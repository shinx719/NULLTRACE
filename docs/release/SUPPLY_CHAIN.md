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

**Повторное сканирование после смены базы frontend (ревью PR #13 J2, 2026-12-04).** Тот же Trivy 0.68.2 (по
digest); база уязвимостей при запуске `--download-db-only` не обновлялась — локальная копия (Vulnerability DB
2026-12-03 13:06 UTC, Java DB 2026-12-03 01:02 UTC) ещё в пределах интервала обновления Trivy. Пересобранные
образы:

| Образ | Сборка | ОС | HIGH/CRITICAL | С доступным исправлением |
|---|---|---|---|---|
| nulltrace-frontend (`nginx:1.30.8-alpine`, nginx 1.30.8-r1) | 2026-12-04 | Alpine 3.24.4 | **0** | 0 |
| nulltrace-backend (с `nulltrace.db.restore`) | 2026-12-04 | Debian 13.8 | 53 (13 CVE, CRITICAL 0) | **0** |
| nulltrace-lab-runner, nulltrace-training-app, nulltrace-zap | 2026-12-03 (не менялись) | — | как выше | 0 |

0 у frontend относится к пакетам Alpine; nginx из nginx.org Trivy с advisories nginx не сопоставляет — см. §5.

## 4. Оставшиеся находки Debian (исправления нет) — остаточный риск (ревью PR #13 J3)

Различаются три вопроса: **присутствие** уязвимого компонента (пакет установлен в образе — да для всех 13),
**наличие исправления** (по Debian Security Tracker на дату проверки — нет ни для одной) и **применимость**
(может ли условие эксплуатации возникнуть в NULLTRACE). «Неприменимо» означает, что необходимое условие
не выполняется в текущей конфигурации, а не что риск отсутствует; остаточный риск указан для каждой записи.

Образы: nulltrace-backend, nulltrace-lab-runner, nulltrace-training-app (база `python:3.12-slim`, Debian 13.8
«trixie», обновления ОС при сборке); 13 CVE — 53 записи Trivy (CVE × двоичный пакет), одинаковые во всех трёх.
Источники: Trivy 0.68.2 (Vulnerability DB 2026-12-03, `upg-py`: статус `affected`/`fix_deferred`) и
Debian Security Tracker (`https://security-tracker.debian.org/tracker/<CVE>`), **проверено 2026-12-04**.
**Повторная проверка:** перед каждым выпуском и не реже раза в месяц; ближайшая — до тега v0.1.0.

| CVE | Пакеты (установленная версия) | Статус Debian 13 (tracker) | Исправлено в | Необходимое условие эксплуатации | Почему неприменимо в NULLTRACE | Остаточный риск |
|---|---|---|---|---|---|---|
| CVE-2026-76642 | util-linux: mount, util-linux, libmount1, libblkid1, libsmartcols1, libuuid1, liblastlog2-2, bsdutils 2.41.5-0+deb13u1; login 1:4.16.0-2+really2.41.5-0+deb13u1 | vulnerable, `<no-dsa>` (Minor issue) | 2.42.3-1 (unstable) | вызов SUID `mount` с хуками X-mount.idmap/owner после сбоя helper | `mount` не вызывается; `no-new-privileges` — SUID не повышает права; capabilities сброшены; процессы не root | низкий: при отказе от `no-new-privileges` или запуске от root условие становится достижимым локально |
| CVE-2026-78408 | те же (util-linux 2.41.5-0+deb13u1) | vulnerable, `<no-dsa>` | 2.42.4-1 (unstable) | привилегированный оператор запускает `nsenter --join-cgroup` в целевой контейнер | `nsenter` не используется; в контейнеры не входят от root на хосте в рамках эксплуатации NULLTRACE | низкий: относится к действиям администратора хоста |
| CVE-2026-78409 | те же | vulnerable, `<no-dsa>` | 2.42.3-1 (unstable) | запись fstab с X-mount.subdir, разрешённая непривилегированному пользователю, и SUID `mount` | fstab не используется, `mount` не вызывается, SUID не действует (`no-new-privileges`) | низкий |
| CVE-2026-78410 | те же | vulnerable, `<no-dsa>` | 2.42.3-1 (unstable) | ограниченные bind-монтирования из fstab и SUID `mount` | то же | низкий |
| CVE-2026-54369 | libacl1 2.3.2-2+b1 | vulnerable, `<no-dsa>` (исправление — новый ABI, только через point release) | 2.4.0-1 (unstable) | привилегированный процесс вызывает `acl_*_file()` для пути, компоненты которого контролирует атакующий | ACL-функции приложениями не вызываются; привилегированных процессов нет; корневая ФС read-only | низкий |
| CVE-2025-69720 | libncursesw6, libtinfo6, ncurses-base, ncurses-bin 6.5+20250216-2 | vulnerable, `<no-dsa>` (Minor issue) | 6.6+20251231-1 (unstable) | запуск утилиты `infocmp` на подготовленных данных terminfo | `infocmp` и терминальные интерфейсы не используются | очень низкий |
| CVE-2026-119373 | libsqlite3-0 3.46.1-7+deb13u2 | vulnerable, `<no-dsa>` (Minor issue) | 3.54.1-1 (unstable) | возможность создать FTS5-таблицу `detail=none` с отрицательными rowid и выполнить prefix MATCH | FTS5 в коде не используется; SQL статический (SQLAlchemy). **Новый путь:** восстановление открывает файл, переданный оператором, — копии с виртуальными таблицами, представлениями и триггерами отклоняются до любых чтений данных, `trusted_schema = OFF` (`nulltrace.db.restore`, тест `vtab`) | низкий: остаётся при подмене SQLite-файла в volume процессом с доступом к Docker/volume (вне модели угроз, `SECURITY.md` §3) |
| CVE-2026-119374 | libsqlite3-0 3.46.1-7+deb13u2 | vulnerable, `<no-dsa>` | 3.54.1-1 (unstable) | БД с повреждённым индексом FTS5 и удаление из неё при `secure-delete` | то же; FTS5 не используется, файлы с виртуальными таблицами при восстановлении отклоняются | низкий (как выше) |
| CVE-2026-119379 | libsqlite3-0 3.46.1-7+deb13u2 | vulnerable, `<no-dsa>` | 3.54.1-1 (unstable) | вызов `sqlite3changeset_apply()` с подготовленным changeset | расширение session модулем `sqlite3` Python не предоставляется и не вызывается | очень низкий |
| CVE-2026-107494 | libssl3t64, openssl, openssl-provider-legacy 3.5.9-1~deb13u1 | vulnerable, `<postponed>` (исправят с будущим обновлением) | 3.6.5-2 (unstable) | QUIC-соединение с удалённым узлом | QUIC не используется; TLS в сервисах не используется; backend и lab-runner не устанавливают исходящих соединений вне Compose | очень низкий |
| CVE-2026-124709 | libssl3t64, openssl, openssl-provider-legacy 3.5.9-1~deb13u1 | vulnerable, `<postponed>` | 3.6.5-2 (unstable) | QUIC-сервер OpenSSL | QUIC-серверов нет | очень низкий |
| CVE-2026-16742 | libsystemd0, libudev1 257.13-1~deb13u1 | vulnerable, `<no-dsa>` (Minor issue) | 261.2-1 (unstable) | работающий systemd-homed и локальный пользователь homed | systemd в контейнерах не запускается; присутствуют только библиотеки | очень низкий |
| CVE-2026-9538 | perl-base 5.40.1-6+deb13u1 | vulnerable, `<postponed>` (ожидание исправления регрессий) | 5.42.3-1 (unstable) | разбор подготовленного tar модулем Perl Archive::Tar | perl во время работы не вызывается; tar-архивы не обрабатываются | очень низкий |

Итог: применимых при текущей конфигурации нет; исправимых нет (исправлены обновлением ОС при сборке).
Остаточный риск — низкий: условия становятся достижимыми при ослаблении hardening (root, отказ от
`no-new-privileges`, возврат capabilities) — это проверяет `hardening_check.py`; для SQLite — при доступе
к volume в обход приложения. Блокеров релиза по §11 не выявлено. Это инженерная оценка по описаниям CVE и
фактическому использованию компонентов, а не формальный анализ эксплуатируемости. CPython и пакеты Python
внутри образов Trivy проверяет по своим базам; зависимости Python и npm дополнительно проверены pip-audit и
npm audit.

## 5. nginx: официальные advisories и переход на 1.30.8 (ревью PR #13 J2)

Источники: https://nginx.org/en/security_advisories.html и https://nginx.org/en/download.html, проверено
2026-12-04: stable — **1.30.8**, mainline — **1.31.10**. Отсутствие находок Trivy доказательством не
считается: nginx в образах nginx.org собран не из пакетов дистрибутива и Trivy его версию с advisories
nginx не сопоставляет; применимость определена по официальному списку.

**Прежняя версия 1.29.8** (`nginxinc/nginx-unprivileged:1.29-alpine`) попадает в диапазон уязвимых
версий всех advisories с исправлением в ветках 1.30/1.31, включая CVE-2026-9256, CVE-2026-42945
(переполнение буфера в `ngx_http_rewrite_module`), CVE-2026-42533 (`map` и regex), CVE-2026-15176,
-93479, -125283, -123634 и др. Часть из них **применима к конфигурации**: `frontend/nginx.conf` использует
`rewrite` (в `location` отчётов), regex-`location`, `map` и `try_files`. Поэтому версия заменена, а не
обоснована как неприменимая.

**Доступность образов (2026-12-04, `docker buildx imagetools inspect`):**

| Образ | Тег | Версия nginx внутри | Итог |
|---|---|---|---|
| `nginxinc/nginx-unprivileged` | `1.30-alpine` = `stable-alpine` | 1.30.6 (сборка 2026-10-19) | уязвима (исправления 1.30.7/1.30.8 отсутствуют); тегов `1.30.8-alpine`, `1.30.7-alpine` нет |
| `nginxinc/nginx-unprivileged` | `mainline-alpine` = `1.31-alpine` | 1.31.7 | уязвима; тега `1.31.10-alpine` нет |
| `nginx` (Docker Official Image) | `1.30.8-alpine` = `1.30-alpine` = `stable-alpine` | **1.30.8**, Alpine 3.24.4 (сборка 2026-11-23) | **выбран** |
| `nginx` (Docker Official Image) | `1.31.10-alpine` | 1.31.10 | mainline — не выбран (стабильная ветка предпочтительна) |

**Решение:** `nginx:1.30.8-alpine@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3`
(индекс; `linux/amd64` — в таблице `docs/ENVIRONMENT.md` §10). Официальный образ по умолчанию запускает
master-процесс от root, поэтому непривилегированный режим воспроизведён явно и проверяется:

- `frontend/nginx-main.conf` — основная конфигурация как у nginx-unprivileged: без директивы `user`, pid и
  временные каталоги proxy/client_body и др. — в tmpfs `/tmp`;
- `USER 101` (пользователь `nginx` образа), порт 8080 (`frontend/nginx.conf`), `read_only`, `cap_drop: ALL`,
  `no-new-privileges`, порты только на `127.0.0.1`, CSP и проксирование `/api/` — без изменений
  (`hardening_check.py`, `security-probe.sh`, `log-hygiene-check.sh`, Playwright).

**Применимость оставшихся advisories к 1.30.8:** все advisories из официального списка, затрагивающие
ветку 1.30, исправлены не позднее 1.30.8 (последнее — CVE-2026-132779 «TLS 1.3 ssl_early_data», 1.30.8+).
Не исправленным для всех версий остаётся только CVE-2009-4487 (неэкранированные данные в error log): в
NULLTRACE error_log — уровень `crit`, журнал доступа содержит только время, метод из белого списка, код,
размер и длительность (ревью PR #5, B2). Используемые в конфигурации модули и директивы: `map` (без regex), `rewrite` с regex,
regex-`location`, `try_files` (без `alias`), `proxy_pass` на фиксированный `backend:8000` (имя разрешается
при запуске, директива `resolver` не используется), `add_header`/`proxy_hide_header`. Не используются: mail
proxy, stream, HTTP/2, HTTP/3/QUIC, TLS (`listen ... ssl`), `resolver`, SSI, slice, mp4, dav, `alias`,
`mirror`, AIO; модули HTTP/2, HTTP/3, mail и stream в двоичном файле присутствуют (сборка nginx.org), но не
включены конфигурацией. Последствия смены базы: Alpine 3.24.4 вместо 3.23.4.

## 6. Лицензии и SBOM

- Лицензия проекта — Apache-2.0 (`LICENSE`, выбор владельца; текст — канонический, SHA-256
  `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4`).
- Сторонние компоненты, LGPL-условия `fpdf2`, происхождение и контрольные суммы шрифтов — `THIRD_PARTY_NOTICES.md`.
- SBOM CycloneDX 1.6 (Trivy) итоговых образов: `docs/release/sbom/nulltrace-{backend,frontend,lab-runner,
  training-app,zap}.cdx.json` (114, 72, 90, 104, 111 компонентов); npm-зависимости bundle frontend — CycloneDX 1.5
  (`npm sbom --omit dev`), `nulltrace-frontend-npm.cdx.json`. SBOM относится к конкретной локальной сборке:
  backend и frontend — 2026-12-04 (после J1/J2), остальные — 2026-12-03; версии пакетов ОС зависят от даты
  сборки (обновления ОС при сборке).
- Несовместимых с Apache-2.0 условий для распространения исходного кода NULLTRACE не выявлено: GPL-компоненты
  присутствуют только как отдельные программы базовых образов ОС, LGPL-3.0 `fpdf2` — немодифицированная
  динамически импортируемая библиотека. **Не является юридическим заключением.**

## 7. Повторная проверка для v0.2.0 (T-032, 2026-12-28)

Образы собраны заново (`--no-cache`, обновления ОС на дату сборки) под отдельными тегами; база Trivy — 2026-12-28.
Разделы 1–5 описывают выпуск v0.1.0, этот раздел — изменения с тех пор.

| Набор | Результат |
|---|---|
| pip-audit: web-core, web-executor, web-gate, lab-runner — по 13, training-app — 30 | 0 |
| pip-audit: backend — 38 | 1: pillow 13.0.0, CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9), исправленной версии нет; 13.1.0 ожидается 2027-01-02 |
| npm audit: 286 | 0 |
| Trivy: frontend (nginx 1.30.9), ZAP | 0 |
| Trivy: backend, lab-runner, training-app, web-executor, gate, stand-catalog, stand-helpdesk | по 16 CVE HIGH в пакетах Debian, исправлений нет |

**nginx 1.30.8 → 1.30.9** (`nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce`).
По https://nginx.org/en/security_advisories.html версии 1.30.8 касаются шесть записей, все исправлены в 1.30.9:

| CVE | Условие | Конфигурация NULLTRACE |
|---|---|---|
| CVE-2026-137663 | отбрасывание тела запроса | **достижимо**: `client_max_body_size 64k`, запросы с телом |
| CVE-2026-141133 | `$document_root` | переменная явно не используется, но `root` и `try_files` есть — неприменимость не доказана |
| CVE-2026-141128, CVE-2026-141135 | TLS 1.3, HTTP/3 с OCSP | не используются |
| CVE-2026-141132 | `underscores_in_headers` | не включено |
| CVE-2026-141138 | `ngx_http_mp4_module` | не используется |

**Debian 13.** CVE-2026-107494 и CVE-2026-124709 (OpenSSL) закрыты обновлением 3.5.10. Остальные 11 записей §4 остаются с прежней
оценкой. Новые пять (статус «исправления нет» — по Trivy; независимо подтверждён архитектором в ревью T-032):

| CVE | Пакет | Условие | Почему неприменимо | Риск |
|---|---|---|---|---|
| CVE-2026-119586 | libsqlite3-0 | `.recover` в консольной утилите `sqlite3` | используется только библиотека; утилита не вызывается | очень низкий |
| CVE-2026-154739, CVE-2026-154740 | libsqlite3-0 | запросы к таблицам FTS5 или подготовленная БД с FTS5 | FTS5 не используется, SQL статический; восстановление отклоняет виртуальные таблицы | низкий |
| CVE-2026-146838 | libc6, libc-bin | `wcrtomb` в кодировке CP1255 (локаль yi_US) | локаль не устанавливается и не используется | очень низкий |
| CVE-2026-91094 | dpkg | распаковка исходных пакетов 3.0 (quilt) | dpkg во время работы не вызывается | очень низкий |

**SBOM** (`sbom/*.cdx.json`) обновлены по этой сборке, добавлены web-executor, gate и оба стенда.
