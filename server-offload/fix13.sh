#!/bin/bash
set -u
echo "=== РЕСТАРТ ЖУРНАЛА ПІСЛЯ БІНДА ==="
systemctl restart systemd-journald.service 2>&1 | head -2
sleep 4
logger -t offload-test "перевірка журнала після рестарту"
sleep 5
ls -la /mnt/storage/disk1/offload/journal | tail -4
du -sh /mnt/storage/disk1/offload/journal 2>/dev/null

echo "=== ДІАЗГНОСТИКА ТАЙМЕРА ==="
journalctl -n 300 --no-pager 2>/dev/null | grep -iE 'offload-watch|timer.*bad' | tail -6
systemd-analyze verify offload-watch.timer 2>&1 | head -6

echo "=== ЗАПАСНЫЙ МОНІТОР ЧЕРЕ КРОН ==="
printf '* * * * * root /usr/libexec/offload-mounts.sh auto >/dev/null 2>&1\n' > /etc/cron.d/offload-watch
chmod 644 /etc/cron.d/offload-watch
systemctl restart cron.service 2>&1 | head -2
rm -f /etc/systemd/system/offload-watch.timer /etc/systemd/system/timers.target.wants/offload-watch.timer
systemctl daemon-reload 2>/dev/null

echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'
cat /etc/cron.d/offload-watch
df -h / /mnt/storage/disk1 | tail -2