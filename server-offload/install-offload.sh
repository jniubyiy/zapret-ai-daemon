#!/bin/bash
# install-offload.sh — устанавка offload фоновых записей на /mnt/storage/disk1
# Запускати от root: bash /tmp/offload/install-offload.sh
set -u

OFFLOAD_ROOT=/mnt/storage/disk1/offload
SWAPFILE=/mnt/storage/disk1/swapfile
SWAP_SIZE=8G

echo "=== 1. Каталоги на offload-диску ==="
for d in journal smartmontools apache2 exim4-spool samba; do
  mkdir -p "$OFFLOAD_ROOT/$d" && echo "ok $OFFLOAD_ROOT/$d"
done
chown -R root:root "$OFFLOAD_ROOT"
chmod 755 "$OFFLOAD_ROOT"

echo "=== 2. Скрипт і юніты ==="
install -m 755 /tmp/offload/usr/libexec/offload-mounts.sh /usr/libexec/offload-mounts.sh
install -m 644 /tmp/offload/etc/systemd/system/offload-mounts.service /etc/systemd/system/offload-mounts.service
install -m 644 /tmp/offload/etc/systemd/system/offload-watch.service /etc/systemd/system/offload-watch.service
install -m 644 /tmp/offload/etc/systemd/system/offload-watch.timer /etc/systemd/system/offload-watch.timer

echo "=== 3. Swap файл на offload-диску (приоритет 10) ==="
if [ ! -f "$SWAPFILE" ]; then
  truncate -s "$SWAP_SIZE" "$SWAPFILE"
  chattr +C "$SWAPFILE" 2>/dev/null || chattr -t NOCOW "$SWAPFILE"
  chmod 600 "$SWAPFILE"
  mkswap "$SWAPFILE"
  echo "створеный $SWAPFILE"
else
  echo "$SWAPFILE уже існуе"
fi

echo "=== 4. fstab: swap приоритеты ==="
cp /etc/fstab /etc/fstab.bak-offload
# sda3 як резерв з низьким приоритетом
grep -q 'pri=-2' /etc/fstab || sed -i '/4441f790-176f-4077-9693-0759690de93c/s/swap$/swap,pri=-2/' /etc/fstab
# новий swap файл з високим приоритетом
grep -q "$SWAPFILE" /etc/fstab || echo "$SWAPFILE none swap pri=10,nofail 0 0" >> /etc/fstab
grep -E 'swap' /etc/fstab

echo "=== 5. Демон-релод і енейбл ==="
systemctl daemon-reload
systemctl enable offload-mounts.service offload-watch.timer
systemctl start offload-mounts.service
swapon -a 2>/dev/null || true

echo "=== 6. Стан ==="
cat /run/offload-mounts.state 2>/dev/null
grep -E 'offload|journal|smartmontools|apache2|exim4|samba' /proc/mounts
free -h | grep -i swap
systemctl list-timers --no-pager 2>/dev/null | grep offload