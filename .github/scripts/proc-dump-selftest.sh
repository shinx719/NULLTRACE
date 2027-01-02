#!/usr/bin/env bash
# T-020, REQ-040: самопроверка proc-dump.sh на синтетическом каталоге вместо /proc. Docker и права root не нужны.
# Гонки воспроизводятся без ожидания: функция cat подменяет состояние каталога при чтении заданного файла.
set -euo pipefail
SCRIPT="$(cat "$(dirname "$0")/proc-dump.sh")"
SH="${PROC_DUMP_SH:-sh}"
W="$(mktemp -d)"
trap 'rm -rf "${W}"' EXIT
N=0

# proc PID [ЗАПУСК] [СОСТОЯНИЕ] [ПОТОКОВ] [МЕТКА] — то же определение доступно и внутри перехватчика
DEF='proc() {
  mkdir -p "$D/$1"
  printf "%s (a) R (b) %s 0 0 0 0 0 0 0 0 0 0 0 0 0 0 20 0 %s 0 %s 0 0\n" "$1" "${3:-S}" "${4:-1}" "${2:-100}" >"$D/$1/stat"
  printf "bin\0arg-%s\0" "${5:-$1}" >"$D/$1/cmdline"
  printf "A=1\0SECRET=env-%s\0" "${5:-$1}" >"$D/$1/environ"
}
once() { [ ! -e "$D.$1" ] && : >"$D.$1"; }
count() { n=0; [ ! -e "$D.c" ] || read -r n <"$D.c"; n=$((n+1)); echo "$n" >"$D.c"; }  # номер чтения → n
sleep() { :; }'
eval "${DEF}"

# check НАЗВАНИЕ КОД ПЕРЕХВАТЧИК [+есть | -нет]… — перехватчик видит путь $1 до чтения; R — вернуть этот код, не читая.
# FN — подмена других команд, OUT — куда идёт stdout.
# Случаи независимы (у каждого свой каталог) и идут параллельно, не более восьми; отказ любого — отказ всей проверки.
check() {
  [ "${N}" -lt 8 ] || wait -n || true
  N=$((N + 1))
  run "$@" &
}
run() {
  trap - EXIT
  local name="$1" want="$2" hook="$3" rc=0 x; shift 3
  : >"${D}.out"
  "${SH}" -c "D='${D}'; ${DEF}
cat() { R=''; case \"\${1#\$D/}\" in ${hook} esac; [ -z \"\$R\" ] || return \$R; command cat \"\$@\"; }
${FN:-}
${SCRIPT}" sh "${D}" >"${OUT:-${D}.out}" 2>"${D}.err" || rc=$?
  [ "${rc}" = "${want}" ] || { echo "FAIL: ${name}: код ${rc}, ожидался ${want}: $(head -c 300 "${D}.err")" >&2; exit 1; }
  if [ "${want}" = 0 ]; then set -- "$@" "+NULLTRACE-PROC-END"; else set -- "$@" "-NULLTRACE-PROC-END"; fi
  for x in "$@"; do
    case "${x}" in
      +*) grep -qaF -- "${x#+}" "${D}.out" || { echo "FAIL: ${name}: нет «${x#+}»" >&2; exit 1; } ;;
      -*) ! grep -qaF -- "${x#-}" "${D}.out" || { echo "FAIL: ${name}: лишнее «${x#-}»" >&2; exit 1; } ;;
    esac
  done
  ! grep -qaE 'env-|arg-' "${D}.err" || { echo "FAIL: ${name}: содержимое процесса в stderr" >&2; exit 1; }
  : >"${D}.ok"
}
fresh() { D="$(mktemp -d "${W}/p.XXXXXX")"; local p; for p in "$@"; do proc "${p}"; done; }

fresh 1 10 20 30
check "все прочитаны" 0 "" +arg-1 +env-1 +arg-10 +env-10 +arg-20 +env-20 +arg-30 +env-30 "+read=4 lost=0 zombies=0"

for p in 10 20 30; do  # первый после главного, средний, последний
  others=(); for o in 1 10 20 30; do [ "${o}" = "${p}" ] || others+=("+env-${o}"); done
  fresh 1 10 20 30
  check "${p} завершился до чтения" 0 "${p}/stat) rm -rf \"\$D/${p}\";;" "${others[@]}" "-env-${p}" "+read=3 lost=1"
  fresh 1 10 20 30
  check "${p} завершился между cmdline и environ" 0 "${p}/environ) rm -rf \"\$D/${p}\";;" "${others[@]}" "+arg-${p}" "-env-${p}" "+lost=1"
  for f in stat cmdline environ; do
    fresh 1 10 20 30
    check "${p} жив, ${f} не читается" 1 "${p}/${f}) R=1;;"
  done
  for f in cmdline environ; do
    fresh 1 10 20 30
    check "${p} жив, ${f} прочитан частично" 1 "${p}/${f}) printf part; R=1;;"
  done
  fresh 1 10 20 30
  check "номер ${p} выдан другому процессу" 0 "${p}/environ) if once r; then proc ${p} 200 S 1 new; fi;;" \
    "${others[@]}" "+arg-${p}" +arg-new +env-new "+read=4"
  fresh 1 10 20 30
  check "номер ${p} выдан процессу с теми же аргументами" 0 "${p}/environ) if once r; then proc ${p} 200; fi;;" \
    "${others[@]}" "+env-${p}" "+read=4"
  fresh 1 10 20 30
  check "номер ${p} выдан другому процессу, он не читается" 1 \
    "${p}/environ) if once r; then proc ${p} 200 S 1 new; fi; R=1;;"
  fresh 1 10 20 30
  check "${p} выполнил exec между чтениями" 0 "${p}/environ) if once r; then proc ${p} 100 S 1 new; fi;;" +arg-new +env-new
  fresh 1 10 20 30; : >"${D}/${p}/cmdline"
  check "${p} жив, cmdline пуст" 1 ""
  # Маркер только во втором чтении cmdline (чтения 1 и 2 — первая попытка): прочитанное обязано попасть в поиск.
  fresh 1 10 20 30
  check "${p}: второе чтение иное, процесс завершился" 0 \
    "${p}/cmdline) count; if [ \$n = 2 ]; then printf arg-second; rm -rf \"\$D/${p}\"; R=0; fi;;" +arg-second "+lost=1"
  fresh 1 10 20 30
  check "${p}: второе чтение частичное, процесс завершился" 0 \
    "${p}/cmdline) count; if [ \$n = 2 ]; then printf arg-second; rm -rf \"\$D/${p}\"; R=1; fi;;" +arg-second "+lost=1"
  for r in 0 1; do  # прочитано целиком либо частично
    fresh 1 10 20 30
    check "${p} жив, второе чтение иное один раз (код ${r})" 0 \
      "${p}/cmdline) count; if [ \$n = 2 ]; then printf arg-second; R=${r}; fi;;" +arg-second "+env-${p}" "+read=4"
    fresh 1 10 20 30
    check "${p} жив, второе чтение всегда иное (код ${r})" 1 \
      "${p}/cmdline) count; if [ \$((n%2)) = 0 ]; then printf arg-second; R=${r}; fi;;" +arg-second
  done
  fresh 1 10 20 30
  check "${p}: второе чтение уже у другого процесса" 0 \
    "${p}/cmdline) count; if [ \$n = 2 ]; then proc ${p} 200 S 1 new; printf arg-second; R=0; fi;;" +arg-second +env-new "+read=4"
  fresh 1 10 20 30
  check "${p}: environ прочитан частично, процесс завершился" 0 \
    "${p}/environ) printf env-part; rm -rf \"\$D/${p}\"; R=1;;" +env-part "+lost=1"
  fresh 1 10 20 30; : >"${D}/${p}/environ"
  check "${p} жив, environ пуст" 1 ""
done

fresh 1 10; proc 20 100 Z 1; : >"${D}/20/cmdline"; : >"${D}/20/environ"
check "зомби без потоков" 0 "" +env-10 "+read=2 lost=0 zombies=1"
fresh 1 10; proc 20 100 Z 5; : >"${D}/20/cmdline"; : >"${D}/20/environ"
check "главный поток завершён, процесс жив" 1 ""
fresh 1 10
check "процесс появился после составления списка" 0 "10/environ) if once r; then proc 5; fi;;" +env-5 "+read=3"
fresh 1 10; echo 100 >"${D}.n"
check "список не устанавливается" 1 "1/stat) read -r k <\"\$D.n\"; k=\$((k+1)); echo \$k >\"\$D.n\"; proc \$k;;"
fresh 1 10; echo 100 >"${D}.n"
check "номер выдаётся заново без конца" 1 "10/environ) read -r k <\"\$D.n\"; k=\$((k+1)); echo \$k >\"\$D.n\"; proc 10 \$k;;"
fresh 10
check "нет главного процесса" 1 ""
fresh 1 10
check "главный процесс завершился" 1 "1/environ) rm -rf \"\$D/1\";;"
fresh
check "пустой список" 1 ""
fresh 1; echo "1 (broken" >"${D}/1/stat"
check "stat не разобран" 1 ""
# Потеря при преобразовании или выводе — отказ сразу, даже если следующая попытка удалась бы.
fresh 1 10
FN='tr() { if once t; then command tr "$@"; return 1; fi; command tr "$@"; }' check "ошибка tr" 1 ""
fresh 1 10
FN='tr() { if once t; then command tr "$@" | head -c 3; return 0; fi; command tr "$@"; }' check "tr оборвал данные без ошибки" 1 ""
fresh 1 10
FN='printf() { case "${2:-}" in *env-10*) if once f; then return 1; fi ;; esac; command printf "$@"; }' \
  check "ошибка вывода один раз" 1 ""
fresh 1 10
OUT=/dev/full check "stdout не принимает данные" 1 ""

wait
ok="$(find "${W}" -maxdepth 1 -name '*.ok' | wc -l | tr -d ' ')"  # отказ виден по отсутствию отметки, а не по коду wait
[ "${ok}" = "${N}" ] || { echo "FAIL: пройдено случаев ${ok} из ${N}" >&2; exit 1; }
echo "OK:   proc-dump.sh: случаев ${N}"
