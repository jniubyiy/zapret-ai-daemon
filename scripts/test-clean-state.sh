#!/bin/bash
# test-clean-state.sh — shell-тест для clean-state.sh во временных каталогах.
# Реальные /run/zapret-ai, /mnt/storage/disk1/zapret-ai и репозиторий не трогается.
# Код возврата: 0 при всех PASS, ненулевой при любом FAIL.

set -u

HERE="$(cd -- "$(dirname "$0")" && pwd)"
CLEAN="$HERE/clean-state.sh"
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

ok()   { echo "PASS $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL $1"; FAIL=$((FAIL+1)); }
chk()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (ожидали '$3', получили '$2')"; fi; }

echo "=== Сценарий 1. Позитивный запуск на фейковой структуре ==="
R="$(mkroot)"
RUN="$R/run"; STOR="$R/storage"; CORE="$R/core"
mkdir -p "$RUN" "$STOR" "$CORE/target"
printf 'x%.0s' 1 2 3 4 5 > "$RUN/traffic.db"
echo 'лог строка' > "$RUN/daemon.log"
echo '1.2.3.4 | drop | ip_ttl=5' > "$STOR/ip-modifiers.list"
echo 'example.com | rst | -' > "$STOR/domain-modifiers.list"
echo 'tcp 22 - main' > "$STOR/ports.list"
printf -- '-- Профиль nfqws2\n--lua-init=@/opt/zapret2/lua/zapret-lib.lua\n' > "$STOR/nfqws2-modifiers.conf"
CONF_BEFORE="$(cat "$STOR/nfqws2-modifiers.conf")"
echo core > "$CORE/core"; echo core > "$CORE/core.123"
echo lock > "$CORE/target/foo"; echo lock > "$CORE/Cargo.lock"

ZAPRET_AI_RUN_DIR="$RUN" ZAPRET_AI_STORAGE_DIR="$STOR" ZAPRET_AI_CORE_DIR="$CORE" \
  bash "$CLEAN" >"$R/out.log" 2>&1
rc=$?
chk "код возврата 0" "$rc" "0"
chk "каталог рантайма нит в списке (пустой)" "$(ls -A "$RUN" | wc -l)" "0"
for f in ip-modifiers.list domain-modifiers.list ports.list; do
  chk "$f существует и пустой" "$(stat -c '%s' "$STOR/$f")" "0"
  chk "$f владелец текущий пользователь" "$(stat -c '%U:%G' "$STOR/$f")" "$(id -un):$(id -gn)"
done
chk "nfqws2-modifiers.conf не изменён" "$(cat "$STOR/nfqws2-modifiers.conf")" "$CONF_BEFORE"
chk "core удалён" "$([ -e "$CORE/core" ] && echo есть || echo нет)" "нет"
chk "core.123 удалён" "$([ -e "$CORE/core.123" ] && echo есть || echo нет)" "нет"
chk "target/foo на месте" "$([ -e "$CORE/target/foo" ] && echo да || echo нет)" "да"
chk "Cargo.lock на месте" "$([ -e "$CORE/Cargo.lock" ] && echo да || echo нет)" "да"

echo "=== Сценарий 2. Идемпотентность (повторный запуск) ==="
ZAPRET_AI_RUN_DIR="$RUN" ZAPRET_AI_STORAGE_DIR="$STOR" ZAPRET_AI_CORE_DIR="$CORE" \
  bash "$CLEAN" >"$R/out2.log" 2>&1
chk "повторный запуск код 0" "$?" "0"

echo "=== Сценарий 3. Отсутствие каталога рантайма ==="
R3="$(mkroot)"; mkdir -p "$R3/storage" "$R3/core"
ZAPRET_AI_RUN_DIR="$R3/run" ZAPRET_AI_STORAGE_DIR="$R3/storage" ZAPRET_AI_CORE_DIR="$R3/core" \
  bash "$CLEAN" >"$R3/out.log" 2>&1
chk "код возврата 0 без рантайм-каталога" "$?" "0"
chk "рантайм-каталог создан и пустой" "$(ls -A "$R3/run" | wc -l)" "0"

echo "=== Сценарий 4. Отсутствие каталога списков ==="
R4="$(mkroot)"; mkdir -p "$R4/run" "$R4/core"
ZAPRET_AI_RUN_DIR="$R4/run" ZAPRET_AI_STORAGE_DIR="$R4/nostor" ZAPRET_AI_CORE_DIR="$R4/core" \
  bash "$CLEAN" >"$R4/out.log" 2>"$R4/err.log"
rc=$?
if [ "$rc" != 0 ]; then ok "код ненулевой без каталога списков"; else bad "код ненулевой без каталога списков (получен 0)"; fi
if grep -q "ошибка" "$R4/err.log"; then ok "сообщение об ошибке есть"; else bad "сообщение об ошибке отсутствует"; fi

echo "=== Сценарий 5. Отсутствие core* ==="
R5="$(mkroot)"; mkdir -p "$R5/run" "$R5/storage" "$R5/core"
ZAPRET_AI_RUN_DIR="$R5/run" ZAPRET_AI_STORAGE_DIR="$R5/storage" ZAPRET_AI_CORE_DIR="$R5/core" \
  bash "$CLEAN" >"$R5/out.log" 2>&1
chk "код возврата 0 без core*" "$?" "0"

echo "=== Итог ==="
echo "PASS: $PASS, FAIL: $FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0
