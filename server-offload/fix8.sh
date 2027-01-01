#!/bin/bash
set -u
echo "=== MKSWAP ПОВНЫМ ПУТЁМ ==="
/sbin/mkswap /mnt/storage/disk1/swapfile 2>&1 | head -5
head -c 8 /mnt/storage/disk1/swapfile | od -An | head -1
echo "=== SWAPON -F ==="
/sbin/swapon -f /mnt/storage/disk1/swapfile 2>&1 | head -5
sleep 2
free -h | grep -i swap
echo "=== ЮНІТ ==="
systemctl reset-failed mnt-storage-disk1-swapfile.swap 2>/dev/null
systemctl start mnt-storage-disk1-swapfile.swap 2>&1 | head -3
sleep 2
free -h | grep -i swap
systemctl is-active mnt-storage-disk1-swapfile.swap && echo своп-актівный
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'