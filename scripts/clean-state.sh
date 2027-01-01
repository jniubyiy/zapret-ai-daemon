#!/bin/bash
# clean-state.sh — очистка накопленного состояния демона zapret-ai перед тестовым запуском.
#
# Кори читаются из env с дефолтами на серверные пути:
#   ZAPRET_AI_RUN_DIR      (дефолт /run/zapret-ai)
#   ZAPRET_AI_STORAGE_DIR  (дефолт /mnt/storage/disk1/zapret-ai)
#   ZAPRET_AI_CORE_DIR     (дефолт /home/ad/zapret-ai-daemon)
#
# Не трогает: nfqws2-modifiers.conf, target/, Cargo.lock.
# Не требует root, не вызывает sudo/su. Идемпотентен.

set -u

RUN_DIR="${ZAPRET_AI_RUN_DIR:-/run/zapret-ai}"
STORAGE_DIR="${ZAPRET_AI_STORAGE_DIR:-/mnt/storage/disk1/zapret-ai}"
CORE_DIR="${ZAPRET_AI_CORE_DIR:-/home/ad/zapret-ai-daemon}"

LISTS="ip-modifiers.list domain-modifiers.list ports.list"
PROTECTED="nfqws2-modifiers.conf"

REMOVED=0
CREATED=0
CORE_REMOVED=0

echo "=== 1. Каталог рантайма $RUN_DIR ==="
if [ -d "$RUN_DIR" ]; then
  if rm -rf "$RUN_DIR" 2>/dev/null; then
    echo "удалено $RUN_DIR (предидущее состояние)"
    REMOVED=$((REMOVED+1))
  else
    # каталог не удаляется (напрмер /run принадлежит root) — чистим содержимое
    n=$(ls -A "$RUN_DIR" | wc -l)
    for e in "$RUN_DIR"/*; do
      [ -e "$e" ] || continue
      rm -rf "$e" 2>/dev/null && echo "удалено $e"
    done
    echo "ок $RUN_DIR — сам каталог не удаляется, вычищено объектов: $n"
  fi
else
  echo "ok $RUN_DIR — не существовал, удалять нечего"
fi
if mkdir -p "$RUN_DIR"; then
  chmod 755 "$RUN_DIR"
  echo "создано $RUN_DIR (владелец $(id -un):$(id -gn), права 755)"
  CREATED=$((CREATED+1))
else
  echo "ошибка: не удался создать каталог $RUN_DIR" >&2
  exit 1
fi

echo "=== 2. Списки воздествия в $STORAGE_DIR ==="
if [ ! -d "$STORAGE_DIR" ]; then
  echo "ошибка: каталог $STORAGE_DIR не существует — списки воздествия некуда класть" >&2
  exit 1
fi
if [ ! -w "$STORAGE_DIR" ]; then
  echo "ошибка: каталог $STORAGE_DIR недоступен на запись для $(id -un)" >&2
  exit 1
fi
for f in $LISTS; do
  p="$STORAGE_DIR/$f"
  if [ -e "$p" ]; then
    rm -f "$p"
    echo "удалено $p"
    REMOVED=$((REMOVED+1))
  else
    echo "ok $p — не существовал"
  fi
  if : > "$p"; then
    echo "создано $p (пустой, владелец $(id -un):$(id -gn))"
    CREATED=$((CREATED+1))
  else
    echo "ошибка: не удался создать пустой $p" >&2
    exit 1
  fi
done

echo "=== 3. Конфиг профия $PROTECTED ==="
if [ -e "$STORAGE_DIR/$PROTECTED" ]; then
  echo "ok $STORAGE_DIR/$PROTECTED — не тронут (содержимое и mtime сохранены)"
else
  echo "ok $STORAGE_DIR/$PROTECTED — не существует, не трогали"
fi

echo "=== 4. Кора в $CORE_DIR ==="
found=0
for c in "$CORE_DIR"/core*; do
  [ -e "$c" ] || continue
  found=1
  if rm -f "$c"; then
    echo "удалено $c"
    CORE_REMOVED=$((CORE_REMOVED+1))
  else
    echo "ошибка: не удался удалить $c" >&2
  fi
done
[ "$found" = 1 ] || echo "ok $CORE_DIR/core* — нит, удалять нечего"

echo "=== 5. Не тронуто ==="
echo "ок $STORAGE_DIR/$PROTECTED — профий nfqws2 не тронут"
echo "ок $CORE_DIR/target — не тронут"
echo "ок $CORE_DIR/Cargo.lock — не тронут"

echo "=== 6. Сводка ==="
echo "удалено каталогов рантайма: $REMOVED; пересоздано объектов: $CREATED; удалено коров: $CORE_REMOVED"
for f in $LISTS; do
  p="$STORAGE_DIR/$f"
  if [ -e "$p" ]; then
    echo "состояние $(stat -c '%U:%G %s байт %n' "$p")"
  fi
done
if [ -d "$RUN_DIR" ]; then
  echo "каталог рантайма: $(stat -c '%U:%G %a %n' "$RUN_DIR"), файлов внутри: $(ls -A "$RUN_DIR" | wc -l)"
fi
echo "Готово к запуску"
exit 0
