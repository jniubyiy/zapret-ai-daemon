#!/bin/bash
set -u
echo "=== SWAP ФАЙЛ ПРАВИЛЬНО ==="
rm -f /mnt/storage/disk1/swapfile
dd if=/dev/zero of=/mnt/storage/disk1/swapfile bs=1M count=8192 2>&1 | tail -2
chattr +C /mnt/storage/disk1/swapfile 2>/dev/null || true
chmod 600 /mnt/storage/disk1/swapfile
lsattr /mnt/storage/disk1/swapfile 2>&1 | head -2
systemctl start mnt-storage-disk1-swapfile.swap 2>&1 | head -3
sleep 2
echo "=== СТАН SWAP ==="
free -h | grep -i swap
systemctl is-active mnt-storage-disk1-swapfile.swap && echo своп-юніт-актівний
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/активных біндів: /'
df -h / /mnt/storage/disk1 | head -4