#!/bin/bash
set -u
echo "=== СТАТУС ЮНІТА ==="
systemctl status offload-mounts.service --no-pager 2>&1 | head -20
journalctl -xeu offload-mounts.service -n 20 --no-pager 2>/dev/null

echo "=== ФІКС [Install] СЕКЦИИ ==="
grep -q '^\[Install\]' /etc/systemd/system/offload-mounts.service || printf '\n[Install]\nWantedBy=multi-user.target\n' >> /etc/systemd/system/offload-mounts.service
grep -q '^\[Install\]' /etc/systemd/system/offload-watch.timer || printf '\n[Install]\nWantedBy=timers.target\n' >> /etc/systemd/system/offload-watch.timer
systemctl daemon-reload
systemctl enable offload-mounts.service offload-watch.timer

echo "=== ФІКС SWAP: знайти правільну команду ==="
command -v mkswap; command -v swapon; command -v swapon-conf
ls /usr/sbin/ | grep -i swap
ls /sbin/ | grep -i swap

echo "=== АКТІНОВАННЯ SWAP ФАЙЛА через юніт ==="
systemctl list-units --type=swap --all --no-pager 2>/dev/null | grep -i swapfile
SWUNIT=$(systemctl list-units --type=swap --all --no-pager 2>/dev/null | awk '/swapfile/{print $1}')
echo "юніт: $SWUNIT"
[ -n "$SWUNIT" ] && systemctl start "$SWUNIT"
swapon -a 2>/dev/null || true
free -h | grep -i swap
cat /proc/swapon 2>/dev/null

echo "=== ПЕРЕМОНТ ЮНІТА ВРУЧНУ ==="
/usr/libexec/offload-mounts.sh auto; echo "код: $?"
cat /run/offload-mounts.state

echo "=== ФІНАЛЬНИЙ СТАН МОНТОВ ==="
grep -E 'offload|journal|smartmontools|apache2|exim4|samba' /proc/mounts