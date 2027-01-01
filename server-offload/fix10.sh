#!/bin/bash
set -u
echo "=== ДРОП-ІН ЖУРНАЛА: Storage=auto ==="
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=auto\nSystemMaxUse=2G\n' > /etc/systemd/journald.conf.d/50-offload.conf
cat /etc/systemd/journald.conf.d/50-offload.conf
systemctl restart systemd-journald.service 2>&1 | head -3
sleep 3
systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -i '^Storage'

echo "=== СТАРТ ТАЙМЕРА МОНІТОРА ==="
systemctl start offload-watch.timer 2>&1 | head -3
systemctl list-timers --no-pager 2>/dev/null | grep offload

echo "=== ВЕРІФІКАЦИЯ ЖУРНАЛА НА DISK1 ==="
sleep 5
ls -la /mnt/storage/disk1/offload/journal | head -5
du -sh /mnt/storage/disk1/offload/journal 2>/dev/null
echo "=== СТАРИЙ КАТАЛОГ ПІД БІНДОМ (невидимий) ==="
umount /var/log/journal 2>/dev/null && du -sh /var/log/journal && mount --bind /mnt/storage/disk1/offload/journal /var/log/journal && echo бінд-вернув
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'
df -h / /mnt/storage/disk1 | tail -2