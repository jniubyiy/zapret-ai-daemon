#!/bin/bash
set -u
echo "=== ЖУРНАЛ: СИНЦІ 30с + МАЛЫЙ ФАЙЛ ==="
printf '[Journal]\nStorage=auto\nSystemMaxUse=2G\nSyncIntervalSec=30s\nSystemMaxFileSize=8M\n' > /etc/systemd/journald.conf.d/99-offload-storage.conf
systemctl restart systemd-journald.service 2>&1 | head -2
sleep 5
logger -t offload-test "синц-перевірка журнала"
echo "чекання 70с до першої синцї..."
sleep 70
ls -la /mnt/storage/disk1/offload/journal | tail -5
du -sh /mnt/storage/disk1/offload/journal 2>/dev/null

echo "=== ФІНАЛЬНЫЙ СТАН УСЄЇ СИСТЕМЫ ==="
cat /run/offload-mounts.state
grep -E '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts
cat /etc/cron.d/offload-watch
systemctl is-active cron.service && echo крон-монітор-актівный
df -h / /mnt/storage/disk1 | tail -2