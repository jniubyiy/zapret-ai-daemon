#!/bin/bash
set -u
echo "=== ТАЙМЕР: СПРОБА МИНІМАЛЬНЫХ ОПЦЫЙ ==="
printf '[Unit]\nDescription=Монітор offload-диска кожді 60 секунд\n\n[Timer]\nOnUnitSec=60\n\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/offload-watch.timer
systemctl daemon-reload 2>/dev/null
systemctl status offload-watch.timer --no-pager 2>&1 | head -5
systemctl start offload-watch.timer 2>&1 | head -3
systemctl list-timers --no-pager 2>/dev/null | grep offload

echo "=== ЖУРНАЛ НА DISK1 ЧЕРЕ 20с ==="
sleep 20
ls -la /mnt/storage/disk1/offload/journal | head -6
du -sh /mnt/storage/disk1/offload/journal 2>/dev/null
echo "=== ЯКІЩО ПУСТО — СТАРУЮ ЖУРНАЛУ СИГНАЛ ==="
logger -t offload-test "перевірка журнала на offload-диск"
sleep 3
ls -la /mnt/storage/disk1/offload/journal | tail -3

echo "=== ФІНАЛЬНЫЙ СТАН ==="
cat /run/offload-mounts.state
grep -E '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts
df -h / /mnt/storage/disk1 | tail -2