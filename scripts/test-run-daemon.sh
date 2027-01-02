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

echo "=== Итог ==="
echo "PASS: $PASS, FAIL: $FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0