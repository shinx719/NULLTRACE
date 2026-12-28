# Отчёт о состоянии окружения разработки

- Дата проверки: 2026-12-02
- Проверил: Claude (T-000)
- Метод: фактический запуск `<tool> --version`, `gh auth status`, GitHub API, `Get-CimInstance`.

## 0. Актуальное состояние (2026-12-02)

| Компонент | Версия / состояние |
|---|---|
| ОС | Windows 11 Home 10.0.26300; WSL 3.0.5.0, Ubuntu 24.04.5 LTS (дистрибутив и swap на D:) |
| Docker | Engine 29.10.1, Compose v5.8.1, Buildx 0.39.1, containerd 2.4.2 — внутри WSL, вызов от root (D-009 отклонён) |
| Python | системный 3.15.2 (не используется проектом); проект — uv-managed CPython 3.12.16 через `uv sync` |
| uv | 0.13.6, кэш `D:\uv\cache` (D-007) |
| Node.js / npm | 26.14.0 LTS / 11.21.3 (winget, официальный MSI nodejs.org) |
| git / gh | 2.55.0 / 2.105.0 |

Разделы ниже — **история проверок** на момент их выполнения. Сведения «не установлено» в §2 устарели,
актуальны данные этой таблицы.

## 1. Система

| Параметр | Значение |
|---|---|
| ОС | Windows 11 Home, сборка 10.0.26300 |
| CPU | Intel Core i5-13420H, 8 ядер / 12 потоков |
| RAM | 15.6 ГБ |
| Гипервизор | Активен (`HypervisorPresent = True`) |
| Диск C: | свободно ≈ 17 ГБ |
| Диск D: (рабочий) | свободно ≈ 64 ГБ |
| Оболочки | PowerShell 5.1, Git Bash |

## 2. Инструменты разработки (на момент T-000, устарело — см. §0)

| Инструмент | Статус | Версия |
|---|---|---|
| git | ✅ установлен | 2.55.0.windows.5 |
| gh (GitHub CLI) | ✅ установлен | 2.105.0 |
| Python | ✅ установлен | 3.15.2 (также uv-managed CPython 3.15.2) |
| pip | ✅ | 26.2.2 |
| uv | ✅ | 0.13.6 |
| Java | ✅ | 25.0.4.1 LTS |
| VS Code | ✅ | 1.148.0 |
| curl | ✅ | 8.21.0 |
| OpenSSL | ✅ | 3.5.7 |
| winget | ✅ | 1.29.380 |
| Node.js / npm | ❌ не установлен | — |
| Docker / docker-compose | ❌ не установлен | — |
| Podman | ❌ не установлен | — |
| WSL | ❌ не установлен (`wsl.exe --install` не выполнялся) | — |
| Go | ❌ не установлен | — |
| make | ❌ не установлен | — |
| pipx, poetry | ❌ не установлены | — |
| nmap | ❌ не установлен | — |

## 3. Git и GitHub

| Проверка | Результат |
|---|---|
| `gh auth status` | ✅ авторизован как `shinx719`, протокол https, scopes: `repo`, `workflow`, `read:org`, `gist` |
| Доступ к `shinx719/NULLTRACE` | ✅ `viewerPermission: ADMIN` |
| Видимость репозитория | **PUBLIC** (оставлен публичным по решению владельца, D-004) |
| Ветка по умолчанию | `main`, защита ветки не настроена |
| Исходное содержимое | 1 коммит `fcdebd6 Initial commit` (README.md) |
| Глобальная git-идентичность | ❌ не настроена (`user.name`/`user.email` пусты) |
| Локальная идентичность репозитория | ✅ настроена: `shinx719` + noreply-адрес GitHub (D-003) |

## 4. Выводы и риски

1. **Нет средства изоляции стендов (блокер для этапа 2).** Docker/WSL/Podman отсутствуют.
   Ограничение CON-001 требует изолированных стендов. Windows 11 Home поддерживает WSL2
   и Docker Desktop (на базе WSL2); гипервизор активен. Установка требует решения владельца (Q-002)
   и, вероятно, перезагрузки.
2. **Мало места на C:** (≈17 ГБ). Образы WSL2/Docker по умолчанию размещаются на C:.
   При установке рекомендуется перенести хранилище образов на D:.
3. **Python 3.15** — очень свежая версия; часть security-библиотек может не иметь
   готовых wheel-пакетов. Через `uv` можно поставить нужную версию Python в изолированное
   окружение проекта, не трогая системную.
4. **Node.js отсутствует** — потребуется, если утверждённый стек включает JS-фронтенд.
5. **Репозиторий публичный** — осознанное решение владельца (D-004), действуют правила из `SECURITY.md` §1.6.
6. Ничего не устанавливалось: стек не утверждён.

## 5. Проверка uv: отдельная версия Python без изменения системной (R-2, 2026-12-02)

**Вывод: работает, проверено.** uv создаёт виртуальное окружение с нужной версией Python,
а системный Python (3.15.2) при этом не меняется.

Найденные интерпретаторы (`uv python list --only-installed`):
- системный CPython 3.15.2;
- uv-managed CPython 3.15.2 и **3.12.16**: уже были установлены через uv ранее, в рамках этой задачи не устанавливались.

Для скачивания доступен, например, CPython 3.13.18. Он не скачивался.

Проверка во временном каталоге вне репозитория, со скачиванием запрещённым через `UV_PYTHON_DOWNLOADS=never`:

```text
$ py -c "import sys; print(sys.version.split()[0])"          # до
3.15.2
$ UV_PYTHON_DOWNLOADS=never uv venv --python 3.12 <tmp>/.v312
$ <tmp>/.v312/Scripts/python.exe -c "import sys; print(sys.version.split()[0])"
3.12.16
$ UV_PYTHON_DOWNLOADS=never uv venv --python 3.15 <tmp>/.venv  → 3.15.2
$ py -c "..."; python --version                                # после
3.15.2 / Python 3.15.2
```

Временные окружения удалены после проверки.

Замечания:
- Python и кэш uv сейчас лежат на C: (`uv python dir`, `uv cache dir`). Перенос на D: описан в
  `docs/research/2026-12-02-wsl2-docker-proposal.md` §5 и требует согласия владельца.
- Версия Python для проекта (`.python-version`, `requires-python`) выбирается в T-002.

## 6. T-004 / T-007: состояние до установки WSL2 и Docker (2026-12-02)

| Проверка | Результат |
|---|---|
| Свободно на C: **до** | 17.10 ГБ (18 365 693 952 байт) |
| Свободно на D: **до** | 64.37 ГБ (69 118 390 272 байт) |
| Текущий процесс с правами администратора | нет (`IsInRole(Administrator) = False`) |
| `wsl.exe` | только встроенный в Windows загрузчик 10.0.26100.8737; `wsl --status` возвращает код 50; пакет WSL из Store не установлен |
| Дистрибутивы Ubuntu | не установлены |
| Ранее существовавший `%UserProfile%\.wslconfig` | **отсутствовал**, сохранять было нечего |
| Системный Python | 3.15.2 |

Что сделано без прав администратора:

- Созданы каталоги `D:\WSL\Ubuntu-24.04` и `D:\uv\cache`.
- Создан `%UserProfile%\.wslconfig` в UTF-8 без BOM, с содержимым как в `infra/wsl/wslconfig.example`:
  `memory=8GB`, `processors=6`, `swap=4GB`, `swapFile=D:\\WSL\\swap.vhdx`.
- Задана пользовательская переменная `UV_CACHE_DIR=D:\uv\cache`. Проверка: `uv cache dir` возвращает `D:\uv\cache`.
  Старый кэш на C: (≈185 МБ) не удалялся.

Что ждёт владельца: шаги 1–2 из `infra/wsl/README.md`. Нужны права администратора и перезагрузка,
а при создании пользователя Ubuntu — пароль, который знает только владелец.

## 7. T-004: результат установки WSL2 + Ubuntu + Docker (2026-12-02)

Шаги 1–2 (WSL и Ubuntu) выполнил владелец. Docker и проверки выполнил Claude через
`wsl -d Ubuntu-24.04 -u root`. Пароль пользователя Linux не запрашивался и нигде не сохранён.

### Установленные версии (фактические)

| Компонент | Версия | Источник |
|---|---|---|
| WSL (пакет Microsoft Store) | 3.0.5.0 | `wsl --version`, `Get-AppxPackage` |
| Ядро WSL2 | 6.18.58.1-microsoft-standard-WSL2 | `uname -r` |
| WSLg | 1.0.79 | `wsl --version` |
| Ubuntu | 24.04.5 LTS (noble) | `lsb_release -a` |
| Docker Engine (client/server) | 29.10.1 (API 1.57) | `docker version` |
| Docker Compose plugin | v5.8.1 | `docker compose version` |
| Docker Buildx plugin | v0.39.1 | `docker buildx version` |
| containerd | v2.4.2 | `containerd --version` |
| runc | 1.5.3 | `runc --version` |
| docker-init | 0.19.0 | `docker version` |

Пакеты взяты из `https://download.docker.com/linux/ubuntu` (stable). Отпечаток ключа подтверждён:
`9DC858229FC7DD38854AE2D88D81803C0EBFCD88`. Docker Desktop не установлен
(`C:\Program Files\Docker\Docker` отсутствует, `docker` в Windows PATH отсутствует).

### Размещение на D:

| Что | Факт | Как проверено |
|---|---|---|
| Дистрибутив | `D:\WSL\Ubuntu-24.04\ext4.vhdx` (2.14 ГБ после установки) | реестр Lxss `BasePath = D:\WSL\Ubuntu-24.04`, `Get-ChildItem` |
| Swap | `D:\WSL\swap.vhdx`; в Ubuntu — `/dev/sdc`, 4 ГБ | `.wslconfig`, `swapon --show`, `Get-ChildItem` |
| Docker data-root | `/var/lib/docker` на `/dev/sdd` (корневая ext4 дистрибутива) | `docker info`, `findmnt` (`verify.sh`) |
| containerd root | `/var/lib/containerd` на `/dev/sdd` | `containerd config dump`, `findmnt` |

`/dev/sdd` — корневой ext4-диск единственного дистрибутива, BasePath которого лежит на D:. Поэтому данные
Docker и containerd физически хранятся в `D:\WSL\Ubuntu-24.04\ext4.vhdx`. Соответствие `/dev/sdd` и vhdx
выведено из этих фактов: изнутри WSL путь к vhdx напрямую не виден.

### Лимиты, systemd и сеть

- `nproc = 6`, `MemTotal = 7944 МиБ` (8 ГБ за вычетом резерва ядра), `Swap = 4096 МиБ`.
- `/etc/wsl.conf`: `[boot] systemd=true`; `systemctl is-system-running` → `running`; `docker.service`
  и `containerd.service` активны.
- Docker API работает только через `/var/run/docker.sock` (`root:docker`, `srw-rw----`). В `daemon.json` нет `hosts`,
  в ExecStart нет `tcp://`, `DOCKER_HOST` не задан. `ss -ltn` показывает только DNS-резолверы
  (`127.0.0.53`, `127.0.0.54`, `10.255.255.254:53`), портов dockerd и containerd нет.
- Защита Windows не менялась: Defender RealTimeProtection = True, брандмауэр включён во всех профилях.

### Свободное место до и после

| Диск | До (§6) | После | Разница |
|---|---|---|---|
| C: | 17.10 ГБ (18 365 693 952 Б) | 15.28 ГБ (16 405 569 536 Б) | −1.82 ГБ |
| D: | 64.37 ГБ (69 118 390 272 Б) | 62.20 ГБ (66 786 242 560 Б) | −2.17 ГБ |

На D: разница совпадает с ростом `ext4.vhdx` и `swap.vhdx`. На C: место заняли пакет WSL и платформа виртуальной машины,
а также всё, что изменилось в системе между замерами (перезагрузка, обновления, кэши). Отдельно вклад WSL на C: не измерялся.

### Прочее

- `UV_CACHE_DIR` в новой сессии PowerShell равен `D:\uv\cache`. Проверено тремя способами: переменная процесса,
  реестр пользователя и `uv cache dir`.
- Системный Python не изменился: `py --version` и `python --version` → 3.15.2; `py -0p` показывает тот же набор интерпретаторов.
- Пользователь Linux добавлен в группу `docker`: `docker run hello-world` от его имени работает.
- Особенность Git Bash: при вызове `wsl.exe ... /path` нужен `MSYS_NO_PATHCONV=1`, иначе пути вида `/etc/...`
  подменяются на пути Git for Windows. В PowerShell этой проблемы нет.

## 8. T-008: точные версии пакетов и повторная проверка (2026-12-02)

`dpkg-query -W -f='${Package} ${Version}\n' ...`:

| Пакет | Версия |
|---|---|
| docker-ce | 5:29.10.1-1~ubuntu.24.04~noble |
| docker-ce-cli | 5:29.10.1-1~ubuntu.24.04~noble |
| docker-compose-plugin | 5.8.1-1~ubuntu.24.04~noble |
| docker-buildx-plugin | 0.39.1-1~ubuntu.24.04~noble |
| containerd.io | 2.4.2-4~ubuntu.24.04~noble |
| docker-ce-rootless-extras | 5:29.10.1-1~ubuntu.24.04~noble (подтянут зависимостью, не используется) |

Проверки после переписывания скриптов (команды выполнялись из корня репозитория):

| Команда | Результат |
|---|---|
| `bash -n infra/wsl/install-docker.sh`, `bash -n infra/wsl/verify.sh` | синтаксис корректен |
| `wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/install-docker.sh` (повторно) | exit 0; «0 newly installed», отпечаток ключа подтверждён, Docker API только через unix-сокет |
| `wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/verify.sh` | exit 0, «ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ» |
| Негативный тест: `wsl ... -- env DOCKER_HOST=unix:///nonexistent.sock bash infra/wsl/verify.sh` | exit 1, `FAIL: команда 'docker version ...' завершилась с кодом 1`: ошибка не маскируется |

## 9. T-008 / T-009: группа docker и Node.js (2026-12-02)

- D-009 отклонён. С согласия владельца выполнено: `wsl -d Ubuntu-24.04 -u root -- gpasswd -d <linux-user> docker` → rc=0.
  - До: `getent group docker` → `docker:x:989:<linux-user>`. После: `docker:x:989:` (пусто).
  - Новая сессия (после `wsl --terminate Ubuntu-24.04`): `id -nG` не содержит `docker`;
    `docker ps` от пользователя → rc=1, `permission denied while trying to connect to the docker API`.
  - `wsl -d Ubuntu-24.04 -u root -- docker ps` → rc=0.
- Node.js для фронтенда установлен в Windows с согласия владельца: `winget install --id OpenJS.NodeJS.LTS -e --version 26.14.0`.
  - Источник: `https://nodejs.org/dist/v26.14.0/node-v26.14.0-x64.msi`; winget сообщил «Successfully verified installer hash».
  - `node --version` → v26.14.0, `npm --version` → 11.21.3, путь `C:\Program Files\nodejs\node.exe`.
  - На C: занято ≈188 МБ.

## 10. T-010: закреплённые базовые образы (проверено 2026-12-03)

Все `FROM` во всех Dockerfile (включая многоэтапные сборки) закреплены по digest: `образ:тег@sha256:…`. Тег оставлен
для читаемости; Docker использует только digest. Digest получены из официальных реестров командой
`docker buildx imagetools inspect <образ:тег>` (Docker Engine 29.10.1, WSL2, `x86_64`); версии внутри образов
проверены запуском. Релизное окружение — `linux/amd64` (машина владельца, WSL2); для многоархитектурных образов
закреплён digest индекса (OCI image index), в который входит `linux/amd64`. Проверку закрепления выполняет
тест `backend/tests/test_t010_image_pins.py` (каждый `FROM` закреплён и его digest записан в этой таблице).

| Образ (исходный тег) | Источник | Digest (закреплён) | `linux/amd64` manifest | Содержимое (проверено) | Где |
|---|---|---|---|---|---|
| `python:3.12-slim` | Docker Hub, официальный образ | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` (index) | `sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217` | Python 3.12.16, Debian 13 | backend, lab-runner, training-app (build, runtime) |
| `ghcr.io/astral-sh/uv:0.13.6` | GHCR, astral-sh (официальный) | `sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0` (index) | `sha256:8b7774a14bb3abde914fda03efcb83f1f7e9163124e5c13e7fb4cc825293f5fa` | uv 0.13.6 | backend, lab-runner, training-app (стадия `uv`) |
| `node:26-alpine` | Docker Hub, официальный образ | `sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f` (index) | `sha256:54087a09bf3fb5524a8fae824de850b332bf914cdeb4a7335896ad3eff534923` | Node v26.14.0, Alpine 3.24 | frontend (build) |
| `nginx:1.30.9-alpine` (заменил `1.30.8-alpine` в T-032, `SUPPLY_CHAIN.md` §7; проверено 2026-12-28) | Docker Hub, официальный образ (Docker Official Image, сопровождает NGINX) | `sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce` (index) | `sha256:e34b30a4e3653605a212b827a52133b54fb40b187547e5899ecd5f0cbe5f9e90` | nginx 1.30.9, Alpine 3.24.4; запуск от uid 101 обеспечивает `frontend/nginx-main.conf` + `USER 101` | frontend (runtime) |
| `ghcr.io/zaproxy/zaproxy` (ZAP 2.17.1; закреплён в T-015, D-019) | GHCR, zaproxy (официальный) | `sha256:e9421ba95e28b0a901738be36ef3bc5697844185b839e1ae12ff1089a85821bc` (manifest одной платформы) | тот же | ZAP 2.17.1, Temurin 17.0.21.1 | lab/zap |

Образы проекта (`nulltrace-*:dev`) собираются локально из этих баз; внешних образов приложения в Compose нет.
GitHub Actions в CI закреплены по SHA коммита (с комментарием версии).

**Порядок контролируемого обновления базового образа:**

1. Отдельная ветка и PR (D-005); одно обновление образа — одно изменение.
2. `docker buildx imagetools inspect <образ:тег>` — получить digest индекса из официального реестра; убедиться, что
   индекс содержит `linux/amd64`.
3. Запустить образ и записать фактические версии (Python, Node, nginx, uv, ZAP, ОС).
4. Обновить `FROM` и эту таблицу (дата проверки, digest, версии); `uv.lock` и `package-lock.json` не менять без
   отдельной необходимости.
5. Полный CI (7 jobs), включая лабораторию; аудит образа (`docs/release/`), проверка лицензий.
6. Для ZAP — дополнительно сверка `lab/zap/addons.txt` и версии движка в D-019 (`APPROVED_ANALYSIS_ENGINE`).

**T-020 (D-024 п. 5): обновления безопасности ОС при сборке.** В runtime-стадии всех образов поверх закреплённой
базы выполняется `apt-get upgrade` (Debian: backend, lab-runner, training-app) или `apk upgrade --no-cache`
(Alpine: frontend, ZAP). Причина: закреплённые digest совпадают с текущими тегами upstream, но содержат исправимые
HIGH/CRITICAL (`docs/release/SUPPLY_CHAIN.md` §3). Следствие: точные версии пакетов ОС определяет дата сборки
(фиксирует SBOM), а пересборка требует сети. Версии nginx, ZAP, Python, Temurin обновлением не меняются.

**Ревью PR #13 J2 (2026-12-04):** `nginxinc/nginx-unprivileged:1.29-alpine` (nginx 1.29.8, ветка без пересборок)
заменён на официальный `nginx:1.30.8-alpine` (с T-032 — `1.30.9-alpine`) — stable с исправлениями всех опубликованных advisories nginx.
`nginx-unprivileged` с 1.30.7+ на эту дату не выпущен (`1.30-alpine` = 1.30.6). Непривилегированный режим
воспроизведён явно: `frontend/nginx-main.conf` (без `user`, pid и временные каталоги в `/tmp`) и `USER 101`.
При обновлении nginx сверять версию с https://nginx.org/en/security_advisories.html (Trivy версию nginx из
nginx.org с advisories не сопоставляет) — `docs/release/SUPPLY_CHAIN.md` §5.
