#!/bin/bash
# offload-mounts.sh — переносить постоянныя фоновыя записи з системного диска
# на /mnt/storage/disk1, з автоматичным фолбеком на системный диск при
# выключении/недоступності диска.
#
# Режыми:
#   auto      — если диск змонтирован і записуємий -> бінд-моунты; иначе -> розбінд
#   primary   — примусово бінд-моунты (для тесту)
#   fallback  — примусово розбінд (системный диск як запасний)
#
# Бінд-моунт робитьтя поверх каталога на системном дисці, потому при
# розмонтувані старыя даныя зноу видимі — то і є фолбеком без втраты даных.

set -u

OFFLOAD_ROOT=/mnt/storage/disk1/offload
STATEFILE=/run/offload-mounts.state
LOGTAG=offload-mounts
MODE=${1:-auto}

# пара: системный путь | імя підкаталога на offload-диску
PAIRS=(
  "/var/log/journal|journal"
  "/var/lib/smartmontools|smartmontools"
  "/var/log/apache2|apache2"
  "/var/spool/exim4|exim4-spool"
  "/var/lib/samba|samba"
)

# службы, котрыя тримают откритыя фд на цих путях — их треба рестартанути
# при змені стану диска, щоб воні підхопили новий (або старий) каталог
SERVICES=(
  systemd-journald.service
  smartmontools.service
  apache2.service
  exim4.service
  smbd.service
)

log() { echo "$LOGTAG: $*"; }

is_bound() { grep -q " $1 " /proc/mounts; }

disk_ready() {
  [ "$MODE" = fallback ] && return 1
  [ "$MODE" = primary ] && { mkdir -p "$OFFLOAD_ROOT" 2>/dev/null; return 0; }
  systemctl is-active mnt-storage-disk1.mount 2>/dev/null || return 1
  mkdir -p "$OFFLOAD_ROOT" 2>/dev/null || return 1
  touch "$OFFLOAD_ROOT/.wtest" 2>/dev/null || return 1
  rm -f "$OFFLOAD_ROOT/.wtest"
  return 0
}

changed=0

if disk_ready; then
  for pair in "${PAIRS[@]}"; do
    src=${pair%%|*}; name=${pair##*|}
    dst="$OFFLOAD_ROOT/$name"
    mkdir -p "$dst" 2>/dev/null || { log "не вдалося створити $dst"; continue; }
    if ! is_bound "$src"; then
      mount --bind "$dst" "$src" 2>/dev/null && { log "бінд $dst -> $src"; changed=1; }
    fi
  done
else
  for pair in "${PAIRS[@]}"; do
    src=${pair%%|*}
    if is_bound "$src"; then
      umount "$src" 2>/dev/null && { log "розбінд $src (фолбек на системный диск)"; changed=1; }
    fi
  done
fi

# запіс стану для монітора і для людскога діазноста
if disk_ready; then echo primary > "$STATEFILE"; else echo fallback > "$STATEFILE"; fi
cur=$(cat "$STATEFILE")

# при змені стану рестартануем службы, щоб воні підхопили актуальний каталог
if [ -f /run/offload-mounts.prev ]; then
  prev=$(cat /run/offload-mounts.prev)
  if [ "$prev" != "$cur" ]; then
    log "стан змінівся $prev -> $cur, рестарт служб"
    for s in "${SERVICES[@]}"; do
      systemctl is-active "$s" 2>/dev/null && systemctl restart "$s" 2>/dev/null && log "рестарт $s"
    done
  fi
fi
cp "$STATEFILE" /run/offload-mounts.prev

exit 0