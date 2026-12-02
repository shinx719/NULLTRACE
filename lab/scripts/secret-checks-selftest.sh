#!/usr/bin/env bash
# Отрицательные проверки закрытого отказа (ревью PR #6, D3): secret_scan.py и safe-logs.sh.
#
# Docker не нужен: safe-logs.sh запускается с поддельной командой `docker` в PATH. Используются
# только случайные значения, созданные во временном каталоге; они не печатаются.
#
# Запуск из корня репозитория: bash lab/scripts/secret-checks-selftest.sh
set -euo pipefail

ROOT="$(pwd)"
SCAN="${ROOT}/lab/scripts/secret_scan.py"
SAFE_LOGS="${ROOT}/lab/scripts/safe-logs.sh"
T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }
scan() { python3 -I "${SCAN}" "$@"; }
rc_of() { local rc=0; "$@" >"${T}/out" 2>"${T}/err" || rc=$?; echo "${rc}"; }
no_leak() {  # в выводе нет ни значений, ни имён файлов с ними
  ! grep -qF -e "${USER_V}" -e "${PASS_V}" "${T}/out" "${T}/err" || fail "$1: значение попало в вывод"
}

rand() { python3 -I -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$1"; }
USER_V="trainee-$(rand 4)"
PASS_V="$(rand 16)"
SECRET="${T}/secret.json"
printf '{"username":"%s","password":"%s"}\n' "${USER_V}" "${PASS_V}" >"${SECRET}"

# --- validate ------------------------------------------------------------------------------------
[ "$(rc_of scan validate "${SECRET}")" = 0 ] || fail "корректный секрет отклонён"
bad() {  # bad <описание> <содержимое>
  printf '%s' "$2" >"${T}/bad.json"
  [ "$(rc_of scan validate "${T}/bad.json")" = 2 ] || fail "validate принял: $1"
  no_leak "validate ($1)"
}
bad "повреждённый JSON" '{"username": "trainee-x'
bad "пустой файл" ''
bad "не объект" '["a","b"]'
bad "нет пароля" '{"username":"trainee-abcdef"}'
bad "лишний ключ" "{\"username\":\"${USER_V}\",\"password\":\"${PASS_V}\",\"x\":1}"
bad "пустой пароль" "{\"username\":\"${USER_V}\",\"password\":\"\"}"
bad "короткий пароль" "{\"username\":\"${USER_V}\",\"password\":\"abc\"}"
bad "пароль-число" "{\"username\":\"${USER_V}\",\"password\":12345678}"
bad "пароль-null" "{\"username\":\"${USER_V}\",\"password\":null}"
bad "пароль-список" "{\"username\":\"${USER_V}\",\"password\":[\"${PASS_V}\"]}"
bad "перевод строки в значении" "{\"username\":\"${USER_V}\",\"password\":\"ab\\ncdefgh\"}"
bad "недопустимый символ" "{\"username\":\"${USER_V}\",\"password\":\"abc def gh\"}"
bad "логин равен паролю" "{\"username\":\"${PASS_V}\",\"password\":\"${PASS_V}\"}"
[ "$(rc_of scan validate "${T}/missing.json")" = 2 ] || fail "validate принял отсутствующий файл"
mkdir "${T}/dir.json"
[ "$(rc_of scan validate "${T}/dir.json")" = 2 ] || fail "validate принял каталог"
ln -s "${SECRET}" "${T}/link.json"
[ "$(rc_of scan validate "${T}/link.json")" = 2 ] || fail "validate принял ссылку"
ok "validate: отсутствующий, повреждённый и некорректный секрет отклоняются (код 2)"

# --- scan ----------------------------------------------------------------------------------------
mkdir -p "${T}/clean/sub"
echo "обычные данные" >"${T}/clean/a.db"; echo "ещё" >"${T}/clean/sub/b.log"
[ "$(rc_of scan scan "${SECRET}" "${T}/clean" --min-files 2)" = 0 ] || fail "чистый каталог не прошёл"
grep -qF "проверено файлов: 2" "${T}/out" || fail "scan: неверный счётчик"

mkdir -p "${T}/leak"
leak_name="${T}/leak/export-${USER_V}.txt"  # имя файла само содержит значение
printf 'x=%s\n' "${PASS_V}" >"${leak_name}"
[ "$(rc_of scan scan "${SECRET}" "${T}/leak")" = 1 ] || fail "утечка не обнаружена"
no_leak "scan (утечка)"
! grep -qF "export-" "${T}/out" "${T}/err" || fail "scan опубликовал имя файла"
[ "$(rc_of scan scan "${SECRET}" "${leak_name}")" = 1 ] || fail "утечка в файле не обнаружена"
no_leak "scan (файл)"

mkdir -p "${T}/dangling"; cp "${T}/clean/a.db" "${T}/dangling/"
ln -s "${T}/nowhere-${PASS_V}" "${T}/dangling/broken-${USER_V}"
[ "$(rc_of scan scan "${SECRET}" "${T}/dangling")" = 2 ] || fail "битая ссылка пропущена"
no_leak "scan (битая ссылка)"

mkdir -p "${T}/fifo"; mkfifo "${T}/fifo/pipe"
[ "$(rc_of timeout 10 python3 -I "${SCAN}" scan "${SECRET}" "${T}/fifo")" = 2 ] || fail "FIFO пропущен или зависание"

mkdir -p "${T}/dirlink"; ln -s "${T}/leak" "${T}/dirlink/sub"
[ "$(rc_of scan scan "${SECRET}" "${T}/dirlink")" = 2 ] || fail "ссылка на каталог пропущена"

if [ "$(id -u)" != 0 ]; then  # root читает файлы без прав доступа — проверка только не от root
  mkdir -p "${T}/noread"; echo x >"${T}/noread/f"; chmod 000 "${T}/noread/f"
  [ "$(rc_of scan scan "${SECRET}" "${T}/noread")" = 2 ] || fail "нечитаемый файл пропущен"
  chmod 600 "${T}/noread/f"
  noread="нечитаемый файл, "
else
  noread=""
fi
[ "$(rc_of scan scan "${SECRET}" "${T}/absent")" = 2 ] || fail "отсутствующая цель принята"
mkdir -p "${T}/empty"
[ "$(rc_of scan scan "${SECRET}" "${T}/empty" --min-files 1)" = 2 ] || fail "пустой каталог принят"
[ "$(rc_of scan scan "${T}/bad.json" "${T}/clean")" = 2 ] || fail "scan с некорректным секретом"
ok "scan: утечка — код 1 без имён файлов и значений; ${noread}битая ссылка, FIFO, ссылка на каталог, отсутствующая цель, пустой каталог — код 2"

# --- safe-logs.sh (поддельный docker) ------------------------------------------------------------
mkdir -p "${T}/bin"
cat >"${T}/bin/docker" <<EOF
#!/usr/bin/env bash
touch "${T}/docker-called"
printf 'app | login user=%s pass=%s\n' "\$(cat "${T}/u")" "\$(cat "${T}/p")"
printf 'runner | ok\n'
exit "\$(cat "${T}/docker-rc")"
EOF
chmod +x "${T}/bin/docker"
printf '%s' "${USER_V}" >"${T}/u"; printf '%s' "${PASS_V}" >"${T}/p"; echo 0 >"${T}/docker-rc"
safe_logs() { rm -f "${T}/docker-called"; LAB_SECRET_FILE="$1" PATH="${T}/bin:${PATH}" bash "${SAFE_LOGS}"; }

[ "$(rc_of safe_logs "${SECRET}")" = 0 ] || fail "safe-logs: корректный секрет"
no_leak "safe-logs"
grep -qF "user=<REDACTED> pass=<REDACTED>" "${T}/out" || fail "safe-logs: значения не заменены"
grep -qF "runner | ok" "${T}/out" || fail "safe-logs: журналы не выведены"

for case in missing corrupt invalid; do
  case "${case}" in
    missing) s="${T}/missing.json" ;;
    corrupt) printf '{"username":' >"${T}/c.json"; s="${T}/c.json" ;;
    invalid) printf '{"username":"%s","password":""}' "${USER_V}" >"${T}/c.json"; s="${T}/c.json" ;;
  esac
  rc="$(rc_of safe_logs "${s}")"
  [ "${rc}" != 0 ] || fail "safe-logs (${case}): нулевой код возврата"
  [ ! -s "${T}/out" ] || fail "safe-logs (${case}): журналы выведены"
  [ ! -e "${T}/docker-called" ] || fail "safe-logs (${case}): журналы запрошены"
  no_leak "safe-logs (${case})"
done

echo 3 >"${T}/docker-rc"
[ "$(rc_of safe_logs "${SECRET}")" != 0 ] || fail "safe-logs: ошибка docker скрыта"
no_leak "safe-logs (ошибка docker)"
ok "safe-logs: при отсутствующем, повреждённом и некорректном секрете журналы не выводятся; ошибка docker — ненулевой код"

echo "Самопроверка закрытого отказа: ПРОЙДЕНА"
