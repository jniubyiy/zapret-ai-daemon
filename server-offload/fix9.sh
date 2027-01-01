#!/bin/bash
set -u
echo "=== NOCOW ЗНОУ + SWAPON ==="
chattr +C /mnt/storage/disk1/swapfile 2>&1 | head -2
lsattr /mnt/storage/disk1/swapfile 2>&1 | head -2
/sbin/swapon /mnt/storage/disk1/swapfile 2>&1 | head -5
sleep 2
free -h | grep -i swap
if systemctl is-active mnt-storage-disk1-swapfile.swap; then
  echo своп-актівный
else
  echo "своп файл на btrfs не приймаєтя ядром — дісейбл юніта, сід sda3 остаєтя як єсть"
  systemctl mask mnt-storage-disk1-swapfile.swap 2>&1 | head -2
  sed -i '\|/mnt/storage/disk1/swapfile|s/^/#/' /etc/fstab
  grep swap /etc/fstab
fi
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'
free -h | grep -i swap