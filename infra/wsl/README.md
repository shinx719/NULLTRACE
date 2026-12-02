# WSL2 + Ubuntu 24.04 + Docker Engine (T-004, решение D-006)

Цель: изолированная среда для тестовых стендов. Дистрибутив WSL2, все данные Docker и swap
лежат на диске с данными (по D-006 это D:). Docker Desktop **не используется**.

Расположение задаётся одной переменной PowerShell. Все команды ниже используют её:

```powershell
$WslRoot = 'D:\WSL'   # значение утверждено в D-006; на другой машине меняется здесь
```

| Что | Где |
|---|---|
| Диск дистрибутива (ext4.vhdx, в нём `/var/lib/docker` и `/var/lib/containerd`) | `$WslRoot\Ubuntu-24.04\` |
| Swap WSL2 | `$WslRoot\swap.vhdx` (путь задан в `.wslconfig`) |
| Лимиты WSL2 | `%UserProfile%\.wslconfig`, шаблон — [`wslconfig.example`](wslconfig.example) |

Все команды `wsl ... bash infra/wsl/...` выполняются **из корня репозитория**: `wsl.exe` передаёт
текущий каталог Windows в Linux, поэтому относительный путь работает.

## Шаг 1. Включение WSL (владелец, нужны права администратора и перезагрузка)

Откройте PowerShell **от имени администратора** и выполните:

```powershell
wsl --install --no-distribution
```

Команда ставит платформу WSL и компонент Windows «Платформа виртуальной машины»
из официального источника Microsoft. Антивирус и брандмауэр не затрагиваются.
**Перезагрузите компьютер.**

## Шаг 2. Установка Ubuntu 24.04 (владелец, обычный PowerShell)

```powershell
wsl --install -d Ubuntu-24.04 --location "$WslRoot\Ubuntu-24.04"
```

При первом запуске Ubuntu попросит создать пользователя Linux и пароль. Придумайте их сами,
**пароль никому не сообщайте и в репозиторий не записывайте**. Затем выйдите командой `exit`.

Если `--location` не поддерживается, установите без него и перенесите (данные не теряются):

```powershell
wsl --install -d Ubuntu-24.04
```

```powershell
wsl --manage Ubuntu-24.04 --move "$WslRoot\Ubuntu-24.04"
```

## Шаг 3. Docker Engine + Compose (без прав администратора Windows)

```powershell
wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/install-docker.sh
```

Скрипт ставит пакеты из официального репозитория Docker, сверяет отпечаток GPG-ключа
и проверяет, что Docker API доступен только через unix-сокет. Скрипт можно запускать повторно.

Пользователи **не** добавляются в группу `docker`: D-009 отклонён, потому что группа даёт права root.
Docker вызывается от root:

```powershell
wsl -d Ubuntu-24.04 -u root -- docker ps
```

## Шаг 4. Проверка

```powershell
wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/verify.sh
```

```powershell
Get-Item "$WslRoot\Ubuntu-24.04\ext4.vhdx", "$WslRoot\swap.vhdx" | Select-Object FullName, Length
```

`verify.sh` сохраняет вывод каждой команды целиком и явно проверяет код выхода. Конвейеров
`| grep -q` и `| head` в нём нет. Код выхода 0 означает, что все критерии пройдены.

## Особенность Git Bash

Из Git Bash вызывайте `wsl.exe` с `MSYS_NO_PATHCONV=1`, иначе Git Bash подменит аргументы-пути
вида `/etc/...`. В PowerShell этой проблемы нет.

## Установленные версии (2026-12-02)

| Пакет / компонент | Версия |
|---|---|
| WSL | 3.0.5.0 (ядро 6.18.58.1-microsoft-standard-WSL2) |
| Ubuntu | 24.04.5 LTS |
| docker-ce, docker-ce-cli | 5:29.10.1-1~ubuntu.24.04~noble (API 1.57) |
| docker-compose-plugin | 5.8.1-1~ubuntu.24.04~noble |
| docker-buildx-plugin | 0.39.1-1~ubuntu.24.04~noble |
| containerd.io | 2.4.2-4~ubuntu.24.04~noble |
| runc | 1.5.3 |
| docker-ce-rootless-extras | 5:29.10.1-1~ubuntu.24.04~noble (подтянут зависимостью, не используется) |

Источник: `dpkg-query -W` и `verify.sh`. Подробности — в `docs/ENVIRONMENT.md` §7–§8.

## Откат (только с согласия владельца)

- `wsl --unregister Ubuntu-24.04` **безвозвратно** удаляет дистрибутив вместе со всеми образами и контейнерами.
- `wsl --uninstall` удаляет пакет WSL.
