#!/usr/bin/env bash
# Локальные секреты областей оценки (вне Git: web/.secrets-v02dev в .gitignore), случайные значения, не печатаются:
# - учётные данные тестовой сессии каждого синтетического стенда (T-024, T-030; D-025 п. 7, Q-007 — локальные слоты);
# - ключ API web-zap каждой области (T-028): <область>/zap_api_key — только web-zap и executor области;
# - ключ управления gate каждой области (T-028 §28.7.3): <область>/gate_key — 32 случайных байта в hex, только gate
#   и executor области.
#   bash web/scripts/generate-stand-secrets.sh [--force]
#   bash web/scripts/generate-stand-secrets.sh --remove
# Каталог — WEB_SECRETS_DIR (только web/.secrets-v02dev). Существующие файлы без --force не заменяются.
set -euo pipefail
cd "$(dirname "$0")/../.."
DIR="${WEB_SECRETS_DIR:-web/.secrets-v02dev}"
case "${DIR}" in web/.secrets-v02dev) ;; *) echo "FAIL: недопустимый WEB_SECRETS_DIR" >&2; exit 1;; esac
FILES=("${DIR}/catalog/stand_credentials.json" "${DIR}/helpdesk/stand_credentials.json")
ZAP_KEYS=("${DIR}/catalog/zap_api_key" "${DIR}/helpdesk/zap_api_key")
GATE_KEYS=("${DIR}/catalog/gate_key" "${DIR}/helpdesk/gate_key")
if [ "${1:-}" = "--remove" ]; then
  rm -f "${FILES[@]}" "${ZAP_KEYS[@]}" "${GATE_KEYS[@]}"
  echo "OK:   секреты областей удалены"
  exit 0
fi
umask 077
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c "$1" || true; }  # SIGPIPE tr — норма
for FILE in "${FILES[@]}"; do
  if [ -e "${FILE}" ] && [ "${1:-}" != "--force" ]; then
    echo "OK:   ${FILE} уже существует (для замены: --force)"
    continue
  fi
  mkdir -p "$(dirname "${FILE}")"
  user="tester-$(rand 8 | tr 'A-Z' 'a-z')"
  pass="$(rand 32)"
  [ "${#pass}" -eq 32 ] || { echo "FAIL: не удалось сгенерировать значение" >&2; exit 1; }
  printf '{"username": "%s", "password": "%s"}\n' "${user}" "${pass}" > "${FILE}.tmp"
  chmod 0444 "${FILE}.tmp"  # читают стенд (uid 10022) и исполнитель (uid 10021) через bind mount
  mv -f "${FILE}.tmp" "${FILE}"
  unset user pass
  echo "OK:   ${FILE} создан (значения не выводятся)"
done
for k in "${ZAP_KEYS[@]}"; do
  if [ -e "${k}" ] && [ "${1:-}" != "--force" ]; then
    echo "OK:   ${k} уже существует (для замены: --force)"
    continue
  fi
  mkdir -p "$(dirname "${k}")"
  key="$(rand 40)"
  [ "${#key}" -eq 40 ] || { echo "FAIL: не удалось сгенерировать значение" >&2; exit 1; }
  printf '%s\n' "${key}" > "${k}.tmp"
  # Читают web-zap (uid 1000) и executor (uid 10021) через bind mount секрета Compose.
  chmod 0444 "${k}.tmp"
  mv -f "${k}.tmp" "${k}"
  unset key
  echo "OK:   ${k} создан (значение не выводится)"
done
for k in "${GATE_KEYS[@]}"; do
  if [ -e "${k}" ] && [ "${1:-}" != "--force" ]; then
    echo "OK:   ${k} уже существует (для замены: --force)"
    continue
  fi
  mkdir -p "$(dirname "${k}")"
  key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  [[ "${key}" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: не удалось сгенерировать значение" >&2; exit 1; }
  printf '%s\n' "${key}" > "${k}.tmp"
  # Читают gate (uid 10031) и executor (uid 10021) через bind mount секрета Compose.
  chmod 0444 "${k}.tmp"
  mv -f "${k}.tmp" "${k}"
  unset key
  echo "OK:   ${k} создан (значение не выводится)"
done
