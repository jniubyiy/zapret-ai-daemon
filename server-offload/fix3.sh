#!/bin/bash
set -u
echo "=== 1. ПЕРЕСТАНОВКА ЮНІТОВ З [Install] ==="
install -m 644 /tmp/offload/etc/systemd/system/offload-mounts.service /etc/systemd/system/offload-mounts.service
install -m 644 /tmp/offload/etc/systemd/system/offload-watch.timer /etc/systemd/system/offload-watch.timer
systemctl daemon-reload 2>/dev/null || true
systemctl enable offload-mounts.service 2>&1 | head -3
systemctl enable offload-watch.timer 2>&1 | head -3
ls -la /etc/systemd/system/multi-user.target.wants/ 2>/dev/null | grep -c offload
ls -la /etc/systemd/system/timers.target.wants/ 2>/dev/null | grep -c offload

echo "=== 2. RESET СТАРОГО FAILED ==="
systemctl reset-failed offload-mounts.service 2>&1 | head -3
systemctl start offload-mounts.service 2>&1 | head -3
systemctl is-active offload-mounts.service && echo юніт-актівний

echo "=== 3. ДІАЗГНОСТИКА SWAP ==="
lsattr /mnt/storage/disk1/swapfile 2>&1 | head -3
systemctl status mnt-storage-disk1-swapfile.swap --no-pager 2>&1 | head -10
journalctl -xe -n 15 --no-pager 2>/dev/null | grep -i swap | head -8

echo "=== 4. ФІКС SWAP: NOCOW + ЗНОУ ==="
chattr +C /mnt/storage/disk1/swapfile 2>/dev/null || chattr -t NOCOW /mnt/storage/disk1/swapfile 2>/dev/null
lsattr /mnt/storage/disk1/swapfile 2>&1 | head -2
systemctl start mnt-storage-disk1-swapfile.swap 2>&1 | head -3
sleep 2
free -h | grep -i swap
grep -i swap /proc/mounts 2>/dev/null

echo "=== 5. ФІНАЛЬНА ВЕРІФІКАЦИЯ ==="
cat /run/offload-mounts.state
grep -E 'offload' /proc/mounts
systemctl list-timers --no-pager 2>/dev/null | grep offload
df -h / /mnt/storage/disk1