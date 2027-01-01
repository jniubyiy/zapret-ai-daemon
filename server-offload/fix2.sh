#!/bin/bash
set -u
echo "=== 1. ВСТАНОВКА ОНОВЛЕНИХ ФАЙЛОВ ==="
install -m 755 /tmp/offload/usr/libexec/offload-mounts.sh /usr/libexec/offload-mounts.sh
install -m 644 /tmp/offload/etc/systemd/system/offload-mounts.service /etc/systemd/system/offload-mounts.service
systemctl daemon-reload 2>/dev/null || true

echo "=== 2. ЕНЕЙБЛ ЮНІТОВ ==="
systemctl enable offload-mounts.service 2>&1 | head -5
systemctl enable offload-watch.timer 2>&1 | head -5
ls -la /etc/systemd/system/multi-user.target.wants/ 2>/dev/null | grep offload
ls -la /etc/systemd/system/timers.target.wants/ 2>/dev/null | grep offload

echo "=== 3. SWAP ФАЙЛ ==="
free -h | grep -i swap
systemctl start mnt-storage-disk1-swapfile.swap 2>&1 | head -5
sleep 2
free -h | grep -i swap
grep -i swap /proc/mounts 2>/dev/null || cat /proc/swapon 2>/dev/null

echo "=== 4. ТЕСТ ФОЛБЕКА (примусовый) ==="
/usr/libexec/offload-mounts.sh fallback; echo "код fallback: $?"
cat /run/offload-mounts.state
grep -cE 'offload' /proc/mounts | sed 's/^/биндів после fallback: /'

echo "=== 5. ПОВЕРНЕННЯ В PRIMARY ==="
/usr/libexec/offload-mounts.sh auto; echo "код auto: $?"
cat /run/offload-mounts.state
grep -E 'offload' /proc/mounts

echo "=== 6. СТАН ЮНІТА ==="
systemctl status offload-mounts.service --no-pager 2>&1 | head -8
systemctl list-timers --no-pager 2>/dev/null | grep offload