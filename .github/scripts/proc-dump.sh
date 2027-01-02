# T-020, REQ-040: аргументы и окружение всех процессов контейнера — в stdout, для поиска учебных секретов.
#
# Выполняется внутри контейнера: docker exec … sh -c "$(cat proc-dump.sh)" sh /proc (POSIX sh: dash, busybox).
# Код 0 и последняя строка «NULLTRACE-PROC-END …» — только если каждый найденный процесс прочитан полностью
# либо доказанно завершился. Содержимое выводится только в stdout; в stderr — номер процесса и причина.
#
# Процесс — это номер и время запуска (поле 22 stat): повторно выданный номер — другой процесс, и его читают заново.
# Чтение принято, если cmdline и environ прочитаны без ошибки и непусты, а время запуска и cmdline до и после
# совпали (exec между чтениями меняет cmdline, не меняя времени запуска). Иначе — повтор; пропустить процесс можно,
# только если его каталога больше нет. Живой нечитаемый процесс после всех попыток — отказ при любом месте в списке.
# Всё прочитанное из cmdline и environ выводится, даже если попытка не принята. Потеря при преобразовании (tr) или
# выводе — отказ сразу: прочитанного повтором не вернуть.
# У зомби без живых потоков аргументов и окружения уже нет. Список перечитывается, пока в нём есть новые процессы.
#
# Границы. Это не мгновенный снимок: процесс, который появился и завершился между просмотрами списка, не виден, как и
# память процесса до чтения. Время запуска измеряется тактами (обычно 10 мс): тот же номер в том же такте не отличить.
# exec с точно теми же аргументами не заметен; окружение тогда прочитано либо до него, либо после.
P="$1"
NL='
'
seen=' ' read_n=0 lost=0 zombies=0 first=''

refuse() { echo "proc-dump: $*" >&2; exit 1; }
load() {  # load ФАЙЛ ЗАМЕНА_NUL → body и код чтения; sh не хранит NUL, поэтому код cat дописан последней строкой
  body="$( { cat "$1" 2>/dev/null; printf '\nrc=%s' "$?"; } | tr '\0' "$2")" || refuse "преобразование не удалось"
  rc="${body##*"${NL}"}"; body="${body%"${NL}"*}"
  case "${rc}" in rc=0) return 0 ;; rc=[1-9]*) return 1 ;; *) refuse "прочитанное оборвано" ;; esac
}
take() {  # как load, но прочитанное сразу выводится для поиска
  took=0; load "$1" "$2" || took=1
  printf '%s\n' "${body}" || refuse "вывод не удался"
  return "${took}"
}
identify() {  # → state, threads, start; имя процесса может содержать пробелы и скобки
  load "$1/stat" ' ' || return 1
  set -- ${body##*) }
  [ "$#" -ge 20 ] || return 1
  state="$1" threads="${18}" start="${20}"
}
dump() {  # dump КАТАЛОГ
  pid="${1##*/}" try=0
  while [ "${try}" -lt 20 ]; do
    [ "${try}" = 0 ] || sleep 0.1
    try=$((try + 1))
    [ -d "$1" ] || { lost=$((lost + 1)); return 0; }
    identify "$1" || continue
    was="${start}"
    case "${seen}" in *" ${pid}:${was} "*) return 0 ;; esac
    if [ "${state}" = Z ] && [ "${threads}" -le 1 ]; then
      zombies=$((zombies + 1)) seen="${seen}${pid}:${was} " found=1
      return 0
    fi
    good=1
    take "$1/cmdline" ' ' && [ -n "${body}" ] || good=0
    args="${body}"
    take "$1/environ" '\n' && [ -n "${body}" ] || good=0
    take "$1/cmdline" ' ' && [ "${body}" = "${args}" ] || good=0
    identify "$1" && [ "${start}" = "${was}" ] || good=0
    [ "${good}" = 1 ] || continue
    read_n=$((read_n + 1)) seen="${seen}${pid}:${was} " found=1
    [ "${pid}" != 1 ] || first=1
    return 0
  done
  refuse "процесс ${pid} существует, но не прочитан"
}

pass=0 found=1
while [ "${found}" = 1 ]; do
  [ "${pass}" -lt 10 ] || refuse "список процессов не установился"
  pass=$((pass + 1)) found=0
  for dir in "${P}"/[0-9]*; do dump "${dir}"; done
done
[ -n "${first}" ] || refuse "главный процесс контейнера не прочитан"
echo "NULLTRACE-PROC-END read=${read_n} lost=${lost} zombies=${zombies}" || refuse "вывод не удался"
