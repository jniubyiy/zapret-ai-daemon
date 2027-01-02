#!/bin/bash
# test-run-daemon.sh — shell-тест для run-daemon.sh через --dry-run.
# Реального su, root и запуска демона не требует. Демон не запускается.
# Код возврата: 0 при всех PASS, ненулевой при любом FAIL.

set -u

HERE="$(cd -- "$(dirname "$0")" && pwd)"
RUN="$HERE/run-daemon.sh"
PASS=0
FAIL=0
TMPROOTS=""

mkroot() {
  d="$(mktemp -d)"
  TMPROOTS="$TMPROOTS $d"
  echo "$d"
}
cleanup() {
  for d in $TMPROOTS; do
    [ -d "$d" ] && rm -rf "$d"
  done
}
trap cleanup EXIT

ok()  { echo "PASS $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL+1)); }
chk() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (ожидали '$3', получили '$2')"; fi; }
has() { if grep -q -- "$2" "$1"; then ok "$3"; else bad "$3 (нет строки '$2' в выводе)"; fi; }
noh() { if grep -q -- "$2" "$1"; then bad "$3 (нашлась строка '$2')"; else ok "$3"; fi; }

echo "=== 1. Синтаксис ==="
if bash -n "$RUN"; then ok "bash -n run-daemon.sh"; else bad "bash -n run-daemon.sh"; fi

echo "=== 2. Dry-run с дефолтным timeout ==="
R="$(mkroot)"
BIN="$R/fake-bin"; mkdir -p "$R/target/debug"; printf '#!/bin/bash\n' > "$BIN"; chmod +x "$BIN"
DRY_RUN=1 ZAPRET_AI_REPO_DIR="$R" ZAPRET_AI_BIN="$BIN" ZAPRET_AI_RUN_DIR="$R/run" \
  ZAPRET_AI_LOG_FILE="$R/run/daemon.log" bash "$RUN" >"$R/d1.log" 2>&1
chk "код возврата 0" "$?" "0"
has "$R/d1.log" "timeout -k 5 20" "строка timeout -k 5 20 есть"
has "$R/d1.log" "mkdir -p" "строка mkdir -p есть"
has "$R/d1.log" "chown ad:ad" "строка chown ad:ad есть"
has "$R/d1.log" "su -c" "строка su -c есть"
has "$R/d1.log" "tee -a" "строка tee -a есть"
noh "$R/d1.log" "sudo" "sudo не используется"

echo "=== 3. Dry-run с переданным timeout ==="
DRY_RUN=1 ZAPRET_AI_REPO_DIR="$R" ZAPRET_AI_BIN="$BIN" bash "$RUN" 5 >"$R/d2.log" 2>&1
chk "код возврата 0" "$?" "0"
has "$R/d2.log" "timeout -k 5 5" "строка timeout -k 5 5 есть"

echo "=== 4. SU_PASS подставляется ==="
SU_PASS=xyz DRY_RUN=1 ZAPRET_AI_REPO_DIR="$R" ZAPRET_AI_BIN="$BIN" bash "$RUN" >"$R/d3.log" 2>&1
if grep -q -- "су-создание каталога" "$R/d3.log"; then ok "строка су-создания непустая"; else bad "строка су-создания пустая"; fi
noh "$R/d3.log" "xyz" "пароль не печатается в выводе"

echo "=== 5. Ошибка при отсутствии бинарника ==="
R5="$(mkroot)"
DRY_RUN=1 ZAPRET_AI_REPO_DIR="$R5" ZAPRET_AI_BIN="$R5/nope" bash "$RUN" >"$R5/o.log" 2>"$R5/e.log"
rc=$?
if [ "$rc" != 0 ]; then ok "код ненулевой без бинарника"; else bad "код ненулевой без бинарника (получен 0)"; fi
if grep -q "бинарник не найден" "$R5/e.log"; then ok "сообщение об ошибке есть"; else bad "сообщение об ошибке отсутствует"; fi

echo "=== 6. Dry-run печатает внутреннюю команду с bash -c и pipefail ==="
has "$R/d1.log" 'bash -c' "в dry-run есть bash -c"
has "$R/d1.log" 'set -o pipefail' "в dry-run есть set -o pipefail"
has "$R/d1.log" 'timeout -k 5 20' "внутренняя команда содержит timeout -k 5 20"

echo "=== 7. Статическая проверка кода возврата (без root/su) ==="
CODE="$(grep -v '^#' "$RUN")"
if echo "$CODE" | grep -q 'PIPESTATUS\[0\]'; then bad "нет PIPESTATUS[0] в коде run-daemon.sh"; else ok "PIPESTATUS[0] не используется в коде"; fi
if echo "$CODE" | grep -q 'PIPESTATUS\[1\]'; then ok "используется PIPESTATUS[1] (код su)"; else bad "нет PIPESTATUS[1]"; fi
if echo "$CODE" | grep -q 'pipefail'; then ok "внутренний пайп под pipefail"; else bad "нет pipefail"; fi
out="$(bash -c 'false | tee /dev/null; echo ${PIPESTATUS[0]}')"
chk "репро PIPESTATUS[0] = код первой команды" "$out" "1"
out2="$(bash -c 'set -o pipefail; false | tee /dev/null; echo $?')"
chk "репро pipefail даёт код левой команды" "$out2" "1"

echo "=== 8. tail не используется ==="
if echo "$CODE" | grep -qE '\btail\b'; then bad "tail не используется в коде run-daemon.sh"; else ok "tail не используется в коде run-daemon.sh"; fi

echo "=== 9. Хвост лога без tail ==="
R9="$(mkroot)"
printf 'l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\nl12\n' > "$R9/log"
# Извлекаем функцию log_tail из скрипта и вызываем её локально.
sed -n '/^log_tail() {/,/^}/p' "$RUN" > "$R9/lt.sh"
. "$R9/lt.sh"
got="$(log_tail 3 "$R9/log" | tr '\n' ' ')"
chk "log_tail 3 возвращает последние 3 строки" "$got" "l10 l11 l12 "
got_all="$(log_tail 20 "$R9/log" | wc -l)"
chk "log_tail при n>строк возвращает все строки" "$got_all" "12"
: > "$R9/empty"
e_out="$(log_tail 5 "$R9/empty")"
if echo "$e_out" | grep -q 'пустой'; then ok "пустой лог опознан"; else bad "пустой лог опознан (получено '$e_out')"; fi
n_out="$(log_tail 5 "$R9/nope")"
if echo "$n_out" | grep -q 'нет'; then ok "отсутствующий лог опознан"; else bad "отсутствующий лог опознан (получено '$n_out')"; fi

echo "=== Итог ==="
echo "PASS: $PASS, FAIL: $FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0