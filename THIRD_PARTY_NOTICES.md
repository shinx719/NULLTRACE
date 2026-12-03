# Сторонние компоненты NULLTRACE v0.1.0

NULLTRACE распространяется по лицензии Apache-2.0 (файл `LICENSE`, выбор владельца проекта). Ниже — сторонние
компоненты, которые попадают в собираемые образы или в собранный frontend, и их лицензии. Перечень составлен по
метаданным зафиксированных версий (`uv.lock`, `package-lock.json`, закреплённые digest образов) на 2026-12-03.

> Это инженерный перечень, **не юридическое заключение**. Перед распространением образов третьим лицам условия
> лицензий нужно проверить с юристом. Машиночитаемый состав образов — SBOM CycloneDX в `docs/release/sbom/`.

## 1. Python — backend (runtime, образ `nulltrace-backend`)

| Пакет | Версия | Лицензия |
|---|---|---|
| alembic | 1.20.1 | MIT |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| fastapi | 0.165.0 | MIT |
| fonttools | 4.69.1 | MIT |
| **fpdf2** | 2.9.0 | **LGPL-3.0-only** (см. п. 6) |
| h11 | 0.16.0 | MIT |
| idna | 3.20 | BSD-3-Clause |
| Mako | 1.4.3 | MIT |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| opentelemetry-api | 1.45.3 | Apache-2.0 |
| pillow | 13.0.0 | MIT-CMU |
| pydantic | 2.14.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| SQLAlchemy | 2.1.9 | MIT |
| starlette | 1.10.0 | BSD-3-Clause |
| typing_extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| uvicorn | 0.55.0 | BSD-3-Clause |

## 2. Python — учебная лаборатория

- `lab-runner`: зависимостей времени выполнения нет (только стандартная библиотека Python).
- `training-app`: fastapi, starlette, uvicorn, pydantic, pydantic_core, anyio, h11, idna, click, annotated-doc,
  annotated-types, typing_extensions, typing-inspection, opentelemetry-api — версии и лицензии как в п. 1.

Dev-зависимости (pytest, ruff, mypy, pypdf, httpx и др.) в образы не попадают.

## 3. Frontend (собранный bundle, раздаётся nginx)

| Пакет | Версия | Лицензия |
|---|---|---|
| react | 19.3.1 | MIT |
| react-dom | 19.3.1 | MIT |
| scheduler | 0.28.0 | MIT |
| react-router | 8.5.3 | MIT |
| @remix-run/route-pattern | 0.22.1 | MIT |
| cookie-es | 3.1.1 | MIT |
| lucide-react | 1.87.0 | ISC |

Инструменты сборки и тестирования (Vite, TypeScript, ESLint, Playwright, Vitest, Tailwind CSS и др.) в bundle не
входят; в образ попадает только результат сборки.

## 4. Шрифты (вложены в backend для PDF)

| Файл | Версия | SHA-256 |
|---|---|---|
| DejaVuSans.ttf | 2.37 | `ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280` |
| DejaVuSans-Bold.ttf | 2.37 | `5c1247acef7f2b8522a31742c76d6adcb5569bacc0be7ceaa4dc39dd252ce895` |
| DejaVuSansMono.ttf | 2.37 | `c805f9436dbc268644c1d9584f01a601a653e028e08fd74b9b949f6cf8304d88` |

Источник: пакет Debian `fonts-dejavu-core` 2.37-8 (upstream https://dejavu-fonts.github.io/), файлы не изменялись.
Лицензия — Bitstream Vera Fonts License с изменениями DejaVu в общественном достоянии; полный текст —
`backend/src/nulltrace/reports/fonts/LICENSE` (SHA-256 `45f48d47…a38a3e`). Шрифты встраиваются в PDF подмножеством
(subset), что лицензией разрешено.

## 5. Базовые образы и ПО в образах

| Образ | Что внутри | Лицензии основных компонентов |
|---|---|---|
| `python:3.12-slim` (Debian 13) | CPython 3.12.16, пакеты Debian | PSF-2.0 (Python); пакеты Debian — по своим лицензиям (GPL, LGPL, MIT, BSD и др.; `/usr/share/doc/*/copyright` в образе) |
| `nginxinc/nginx-unprivileged:1.29-alpine` (Alpine 3.23) | nginx 1.29.8, пакеты Alpine | BSD-2-Clause (nginx); пакеты Alpine — по своим лицензиям (musl — MIT, busybox — GPL-2.0 и др.) |
| `ghcr.io/zaproxy/zaproxy` (ZAP 2.17.1) | ZAP, Eclipse Temurin 17, пакеты Alpine | Apache-2.0 (ZAP и оставленные дополнения: `pscan`, `pscanrules` и др. — см. `lab/zap/addons.txt`); GPL-2.0 with Classpath Exception (OpenJDK/Temurin) |
| `node:26-alpine` | Node.js 26 (только стадия сборки frontend) | MIT (Node.js); в итоговый образ не попадает |
| `ghcr.io/astral-sh/uv:0.13.6` | uv (только стадии сборки) | MIT или Apache-2.0; в итоговые образы не попадает |

Образы закреплены по digest (`docs/ENVIRONMENT.md` §10). При сборке поверх базы устанавливаются обновления
безопасности ОС (D-024), поэтому точные версии пакетов ОС фиксирует SBOM конкретной сборки.

ZAP используется без изменений исходного кода: производный образ только удаляет лишние дополнения и задаёт
конфигурацию запуска. NULLTRACE обращается к ZAP по его API внутри изолированной сети и не встраивает код ZAP.

## 6. Условия LGPL-3.0 для fpdf2

`fpdf2` используется как отдельная немодифицированная Python-библиотека, установленная в виртуальное окружение
образа (`/opt/venv`), и импортируется динамически. Исходный код библиотеки (Python) присутствует в образе и
доступен в PyPI (https://pypi.org/project/fpdf2/2.9.0/); пользователь может заменить её другой совместимой версией
(пересборка образа с изменённой версией в `backend/pyproject.toml`/`uv.lock`). Текст лицензии поставляется вместе
с пакетом (`fpdf2-2.9.0.dist-info/` в образе). Изменения в `fpdf2` проектом не вносились.

## 7. Уточнение к D-023

В D-023 среди транзитивных зависимостей `fpdf2` указан `defusedxml`. По метаданным `fpdf2` 2.9.0 обязательные
зависимости — только `Pillow` и `fonttools`; `defusedxml` в составе образа отсутствует (проверено по `uv export
--no-dev`). Перечень выше — фактический.
