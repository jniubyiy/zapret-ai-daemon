#!/bin/bash
set -u
echo "=== ЖУРНАЛ SWAP ЮНІТА ==="
journalctl -xeu mnt-storage-disk1-swapfile.swap -n 20 --no-pager 2>/dev/null | tail -12
echo "=== РУЧНЫЙ SWAPON ==="
command -v swapon; ls /usr/sbin/swapon /sbin/swapon 2>/dev/null
/usr/sbin/swapon /mnt/storage/disk1/swapfile 2>&1 | head -5 || swapon /mnt/storage/disk1/swapfile 2>&1 | head -5
sleep 2
free -h | grep -i swap
echo "=== ЯКЩЕ НЕ АКТІВНЫЙ — ПЕРЕСТАРТ ЮНІТА ==="
systemctl reset-failed mnt-storage-disk1-swapfile.swap 2>/dev/null
systemctl restart mnt-storage-disk1-swapfile.swap 2>&1 | head -3
sleep 2
free -h | grep -i swap
systemctl is-active mnt-storage-disk1-swapfile.swap && echo своп-актівный
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'