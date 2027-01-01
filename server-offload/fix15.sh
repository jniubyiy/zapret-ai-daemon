#!/bin/bash
set -u
echo "=== ПРИБРАТИ volatile.conf ==="
mv /etc/systemd/journald.conf.d/volatile.conf /etc/systemd/journald.conf.d/volatile.conf.bak-offload
systemctl restart systemd-journald.service 2>&1 | head -2
sleep 4
systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -iE '^Storage|^SyncIntervalSec'
logger -t offload-test "фінальна перевірка журнала на offload"
sleep 40
ls -la /mnt/storage/disk1/offload/journal | tail -4
du -sh /mnt/storage/disk1/offload/journal 2>/dev/null
echo "=== ФІНАЛ ==="
cat /run/offload-mounts.state
grep -cE '/var/log/journal|/var/lib/smartmontools|/var/log/apache2|/var/spool/exim4|/var/lib/samba' /proc/mounts | sed 's/^/біндів: /'
df -h / /mnt/storage/disk1 | tail -2