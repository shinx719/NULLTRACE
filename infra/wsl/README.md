# WSL2 + Ubuntu 24.04 + Docker Engine (T-004, решение D-006)

Цель: изолированная среда для тестовых стендов. Дистрибутив WSL2 и все данные Docker
лежат на D:, swap тоже на D:. Docker Desktop **не используется**.

| Что | Где |
|---|---|
| Диск дистрибутива (ext4.vhdx, в нём `/var/lib/docker`) | `D:\WSL\Ubuntu-24.04\` |
| Swap WSL2 | `D:\WSL\swap.vhdx` |
| Лимиты WSL2 | `%UserProfile%\.wslconfig` — копия в `wslconfig.example` |

## Шаг 1. Включение WSL (владелец, нужны права администратора и перезагрузка)

Откройте PowerShell **от имени администратора** и выполните:

```powershell
wsl --install --no-distribution
```

Команда ставит платформу WSL и компонент Windows «Платформа виртуальной машины»
из официального источника Microsoft. Антивирус и брандмауэр не затрагиваются.
**Перезагрузите компьютер.**

## Шаг 2. Установка Ubuntu 24.04 на D: (владелец, обычный PowerShell)

```powershell
wsl --version
```

```powershell
wsl --install -d Ubuntu-24.04 --location D:\WSL\Ubuntu-24.04
```

При первом запуске Ubuntu попросит создать пользователя Linux и пароль. Придумайте их сами,
**пароль никому не сообщайте и в репозиторий не записывайте**. Затем выйдите командой `exit`.

Если `--location` не поддерживается, установите без него и перенесите (данные не теряются):

```powershell
wsl --install -d Ubuntu-24.04
```

```powershell
wsl --manage Ubuntu-24.04 --move D:\WSL\Ubuntu-24.04
```

## Шаг 3. Docker Engine + Compose (Claude, без прав администратора Windows)

```powershell
wsl -d Ubuntu-24.04 -u root -- bash /mnt/d/Projects/NULLTRACE/infra/wsl/install-docker.sh <имя-пользователя-linux>
```

Скрипт ставит пакеты из официального репозитория Docker, сверяет отпечаток GPG-ключа
и проверяет, что Docker API доступен только через unix-сокет.

Добавление пользователя в группу `docker` даёт ему права, равные root внутри WSL.
Для однопользовательской dev-среды это приемлемо и записано как риск.

## Шаг 4. Проверка (Claude)

```powershell
wsl -d Ubuntu-24.04 -u root -- bash /mnt/d/Projects/NULLTRACE/infra/wsl/verify.sh
```

```powershell
Get-Item D:\WSL\Ubuntu-24.04\ext4.vhdx, D:\WSL\swap.vhdx | Select-Object FullName, Length
```

Кроме того, Claude сравнивает свободное место на C: и D: с замером до установки и убеждается,
что системный Python остался 3.15.2.

## Статус

Выполнено 2026-12-02. `verify.sh` завершился с кодом 0, результаты в `docs/ENVIRONMENT.md` §7.

Из Git Bash вызывайте `wsl.exe` с `MSYS_NO_PATHCONV=1`, иначе Git Bash подменит аргументы-пути вида `/mnt/...`, `/etc/...`.

## Откат (только с согласия владельца)

- `wsl --unregister Ubuntu-24.04` **безвозвратно** удаляет дистрибутив вместе со всеми образами и контейнерами.
- `wsl --uninstall` удаляет пакет WSL.
