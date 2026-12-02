#!/usr/bin/env bash
# Отрицательный self-test Gitleaks (T-005, D-008).
#
# Проверяет, что Gitleaks:
#   1) находит заведомо фиктивный секрет (exit code 1);
#   2) маскирует его в выводе (--redact): значение секрета в выводе отсутствует.
#
# Тест выполняется во временном git-репозитории вне рабочего checkout. Фиктивное значение генерируется
# случайно при каждом запуске и нигде не сохраняется. Вывод Gitleaks и сам секрет не печатаются:
# скрипт выводит только итог проверок. Рабочий репозиторий не затрагивается.
# --verbose нужен, чтобы находка попала в вывод и маскирование проверялось на реальном тексте находки.
#
# Использование: gitleaks-selftest.sh <путь-к-бинарнику-gitleaks> [<путь-к-.gitleaks.toml>]
# Если конфиг указан, проверяется именно он (правила проекта); иначе — стандартные правила Gitleaks.
set -euo pipefail

GITLEAKS="${1:?укажите путь к бинарнику gitleaks}"
CONFIG="${2:-}"
fail() { echo "SELF-TEST FAIL: $*" >&2; exit 1; }

workdir="$(mktemp -d)"
cleanup() { rm -rf "${workdir}"; }
trap cleanup EXIT

# Случайный токен в формате GitHub PAT (ghp_ + 36 символов). Заведомо недействителен: нигде не выдавался.
rand="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36 || true)"
[ "${#rand}" -eq 36 ] || fail "не удалось сгенерировать фиктивное значение"
fake="ghp_${rand}"

# В GitHub Actions значение дополнительно маскируется в логах раннера.
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then echo "::add-mask::${fake}"; fi

repo="${workdir}/repo"
git init -q "${repo}"
git -C "${repo}" config user.name "gitleaks-selftest"
git -C "${repo}" config user.email "selftest@invalid.example"
git -C "${repo}" config commit.gpgsign false
printf 'github_token = "%s"\n' "${fake}" > "${repo}/config.ini"
git -C "${repo}" add config.ini
git -C "${repo}" commit -q -m "self-test: fake secret"

config_args=()
if [ -n "${CONFIG}" ]; then
  [ -f "${CONFIG}" ] || fail "конфиг ${CONFIG} не найден"
  config_args=(--config "$(realpath "${CONFIG}")")
fi

rc=0
out="$("${GITLEAKS}" git "${repo}" "${config_args[@]}" --redact --verbose --no-banner --no-color --exit-code 1 2>&1)" || rc=$?
unset rand

[ "${rc}" -eq 1 ] || fail "ожидался exit code 1 (утечка найдена), получен ${rc}"
echo "OK: Gitleaks нашёл фиктивный секрет (exit code 1)"

[[ "${out}" != *"${fake}"* ]] || fail "значение фиктивного секрета присутствует в выводе — маскирование не работает"
[[ "${out}" != *"${fake:4:20}"* ]] || fail "фрагмент фиктивного секрета присутствует в выводе"
echo "OK: значение секрета в выводе отсутствует (--redact)"

[[ "${out}" == *"REDACTED"* ]] || fail "в выводе нет отметки REDACTED"
echo "OK: вывод содержит отметку REDACTED"

[[ "${out}" == *"leaks found: 1"* ]] || fail "ожидалась ровно одна находка"
echo "OK: ровно одна находка"

unset fake out
echo "Gitleaks self-test: ПРОЙДЕН"
