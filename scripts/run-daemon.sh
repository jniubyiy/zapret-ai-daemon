#!/bin/bash
# run-daemon.sh — запуск демона zapret-ai под root через su с timeout.
#
# Аргумент: timeout в секундах (дефолт 20).
# Env:
#   SU_PASS              пароль для su (дефолт 123)
#   ZAPRET_AI_REPO_DIR   репозиторий (дефолт /home/ad/zapret-ai-daemon)
#   ZAPRET_AI_RUN_DIR    каталог рантайма (дефолт /run/zapret-ai)
#   ZAPRET_AI_BIN        бинарник (дефолт $REPO_DIR/target/debug/zapret-ai-daemon)
#   ZAPRET_AI_LOG_FILE   лог (дефолт $RUN_DIR/daemon.log)
#   DRY_RUN=1 или --dry-run — печатать команды, не выполняя их; root не требует.
#
# Лог идёт в tee -a "$LOG_FILE" и на консоль. Код возврата — от su/timeout
# (через PIPESTATUS[0]), не от tee. Никаких sudo, никакого chown -R после выхода.

set -u

TIMEOUT=${1:-20}
SU_PASS=${SU_PASS:-123}
REPO_DIR=${ZAPRET_AI_REPO_DIR:-/home/ad/zapret-ai-daemon}
RUN_DIR=${ZAPRET_AI_RUN_DIR:-/run/zapret-ai}
BIN=${ZAPRET_AI_BIN:-$REPO_DIR/target/debug/zapret-ai-daemon}
LOG_FILE=${ZAPRET_AI_LOG_FILE:-$RUN_DIR/daemon.log}

DRY=0
if [ "${DRY_RUN:-}" = 1 ] || [ "${DRY_RUN:-}" = true ]; then DRY=1; fi
for a in "$@"; do
  [ "$a" = "--dry-run" ] && DRY=1
done

echo "=== 1. Параетры ==="
echo "timeout: $TIMEOUT сек; репозиторий: $REPO_DIR; бинарник: $BIN"
echo "каталог рантайма: $RUN_DIR; лог: $LOG_FILE; режим: $( [ "$DRY" = 1 ] && echo dry-run || echo боевой )"

MKDIR_CMD="mkdir -p '$RUN_DIR' && chown ad:ad '$RUN_DIR' && chmod 755 '$RUN_DIR'"
RUN_CMD="cd '$REPO_DIR' && timeout -k 5 '$TIMEOUT' '$BIN'"
TEED_CMD="$RUN_CMD 2>&1 | tee -a '$LOG_FILE'"

if [ ! -x "$BIN" ]; then
  echo "ошибка: бинарник не найден или не исполняем: $BIN" >&2
  exit 1
fi

if [ "$DRY" = 1 ]; then
  echo "=== 2. Dry-run: команды, которые будут выполнены ==="
  echo "су-создание каталога: su -c \"$MKDIR_CMD\""
  echo "запуск демона: $TEED_CMD"
  echo "=== 3. Сводка (dry-run) ==="
  echo "timeout: $TIMEOUT; лог: $LOG_FILE; ничего не выполнено"
  exit 0
fi

echo "=== 2. Проверка бинарника ==="
if [ ! -x "$BIN" ]; then
  echo "ошибка: бинарник не найден или не исполняем: $BIN" >&2
  exit 1
fi
echo "ок $BIN существует и исполняем"

echo "=== 3. Создание каталога рантайма через su ==="
echo "$SU_PASS" | su -c "$MKDIR_CMD"
if [ $? != 0 ]; then
  echo "ошибка: не удался создать/подготовить $RUN_DIR через su" >&2
  exit 1
fi
echo "ок $RUN_DIR готов (владелец ad:ad, права 755)"

echo "=== 4. Запуск демона под root ==="
echo "$SU_PASS" | su -c "$TEED_CMD"
RC=${PIPESTATUS[0]}

echo "=== 5. Сводка ==="
echo "timeout: $TIMEOUT сек; код возврата: $RC; лог: $LOG_FILE"
exit "$RC"