#!/bin/bash
set -u
echo "=== ЖУРНАЛ: Storage=auto ПІЗЖЕ volatile ==="
printf '[Journal]\nStorage=auto\nSystemMaxUse=2G\n' > /etc/systemd/journald.conf.d/99-offload-storage.conf
rm -f /etc/systemd/journald.conf.d/50-offload.conf
systemctl restart systemd-journald.service 2>&1 | head -2
sleep 3
systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -A2 99-offload
ls /mnt/storage/disk1/offload/journal | head -3

echo "=== ПРИЧИНА BAD-SETTING ТАЙМЕРА ==="
journalctl -n 200 --no-pager 2>/dev/null | grep -i 'offload-watch' | tail -5
echo "=== КОНВЕНЦІІ ІНЫХ ТАЙМЕРОВ ==="
cat /lib/systemd/system/logrotate.timer
cat /lib/systemd/system/exim4-base.timer