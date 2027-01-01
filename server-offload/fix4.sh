#!/bin/bash
set -u
echo "=== 1. SWAP ФАЙЛ БЕЗ ХОЛОВ ==="
rm -f /mnt/storage/disk1/swapfile
dd if=/dev/zero of=/mnt/storage/disk1/swapfile bs=1M count=8192 conv=fdsync 2>&1 | tail -2
chattr +C /mnt/storage/disk1/swapfile 2>/dev/null || true
chmod 600 /mnt/storage/disk1/swapfile
lsattr /mnt/storage/disk1/swapfile 2>&1 | head -2
mkswap /mnt/storage/disk1/swapfile 2>/dev/null || true
systemctl start mnt-storage-disk1-swapfile.swap 2>&1 | head -3
sleep 2
free -h | grep -i swap

echo "=== 2. ПРАВІЛЬНА ВЕРІФІКАЦИЯ БІНДОВ ==="
cat /run/offload-mounts.state
grep -E '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts

echo "=== 3. СТАН ЮНІТОВ ==="
systemctl is-active offload-mounts.service && echo offload-mounts: ок
systemctl list-timers --no-pager 2>/dev/null | grep offload
ls -la /etc/systemd/system/multi-user.target.wants/ /etc/systemd/system/timers.target.wants/ 2>/dev/null | grep offload

echo "=== 4. ТЕСТ ФОЛБЕКА ЗНОУ (повний цикл) ==="
/usr/libexec/offload-mounts.sh fallback >/dev/null; echo "fallback код: $?"
grep -cE '/var/log/journal|/var/lib/smartmontools' /proc/mounts | sed 's/^/биндів у fallback: /'
/usr/libexec/offload-mounts.sh auto >/dev/null; echo "auto код: $?"
grep -cE '/var/log/journal|/var/lib/smartmontools' /proc/mounts | sed 's/^/биндів у primary: /'
cat /run/offload-mounts.state