# zapret2 в Linux-среде: архитектура и фаервол

## 1. Механизм перехвата — NFQUEUE

В Linux трафик перехватывается из ядра в пользовательское пространство через
подсистему **NFQUEUE**. Движок `nfqws2` линкуется с `libnetfilter_queue`,
`libnfnetlink` и `libmnl` (см. `LIBS_LINUX` в `nfq2/Makefile`).

В коде (`nfq2/nfqws.c`):
```c
#include <libnetfilter_queue/libnetfilter_queue.h>
#define NF_DROP   0
#define NF_ACCEPT 1
```

Очередь адресзуется номером очереди (`--qnum=<int>`; в скриптах `QNUM=300`).
Правило фаервола должно слать пакет именно в этот номер с флагом `bypass`.

## 2. nftables-путь (рекомендуемый, FWTYPE=nftables)

Из `common/nft.sh`. Таблица создаётся как:
```
nft add table inet zapret2
```
Имя таблицы переопределяется через `$ZAPRET_NFT_TABLE`, дефолт — `zapret2`.

### Цепочки

Скрипт создаёт служебные цепочки с хуками, в частности:
```
add chain inet zapret2 forward_hook { type filter hook forward priority -1; }
add chain inet zapret2 flow_offload
add chain inet zapret2 flow_offload_zapret
add chain inet zapret2 flow_offload_always
```
Также используются цепочки с суффиксом `_hook` (для активации по условию)
и цепочки `pre*` / `post*` для режимов prerouting и postrouting.

### Активация цепочки (условный jump из хука)

`nft_activate_chain4` / `nft_activate_chain6` генерируют правило-переход:
```
rule="meta mark and $DESYNC_MARK == 0 $markf"
[ $b = 1 ] && rule="$rule $flt_ifname @wanif"
rule="$rule ip $2 != @nozapret jump $1"
```
Дословно:
```
nft add rule inet zapret2 pre_hook \
  meta mark and 0x40000000 == 0 oifname @wanif ip daddr != @nozapret jump pre
```
Где:
- `meta mark and 0x40000000 == 0` — защита от петли;
- `oifname @wanif` для post-цепочек, `iifname @wanif` для pre-цепочек
  (определяется через `starts_with "$1" pre`);
- `ip daddr != @nozapret` / `ip saddr != @nozapret` — исключение «не-Zapret» адресов;
- `jump <цепочка>` — переход в рабочую цепочку.

### Правило очереди

`nft_fw_nfqws_post4` и `nft_fw_nfqws_pre4` генерируют:
```
rule="meta nfproto ipv6 $filter"
nft_insert_rule $chain $rule $CONNMARKER FW_EXTRA_POST queue num $port bypass
```
Дословный пример для IPv6:
```
nft insert rule inet zapret2 post meta nfproto ipv6 tcp dport {80,443} ct original packets 1-20 queue num 300 bypass
```

### Ограничение по числу пакетов (важно для CPU)

`nft_first_packets`:
```
[ "$1" = 1 ] && echo "ct original packets 1"
иначе        echo "ct original packets 1-$1"
```
То есть `NFQWS2_TCP_PKT_OUT=20` означает «перехватывать только первые 20 пакетов
исходящего потока». Это реализация `--dpi-desync-cutoff=nX` на уровне ядра и
существенно экономит CPU.

`nft_apply_nfqws_in_out` строит правила так:
```
f4="$1 dport {$2} $first_packets_only"      # для исходящего
nft_fw_nfqws_post   "$f4" "$f6" $QNUM       # post (postrouting)
nft_fw_reverse_nfqws_rule "$f4" "$f6" $QNUM # для входящего (реверс правила)
```
Спецальное значение `keepalive` для PKT отключает лимитер пакетов
(нужно для stateless-DPI на plain HTTP keep-alive; очень CPU-затратно).

### CONNMARKER и ICMP time-exceeded

```
CONNMARKER=
[ "$FILTER_TTL_EXPIRED_ICMP" = 1 ] && is_postnat &&
  CONNMARKER="ct mark set ct mark or $DESYNC_MARK"
```
В POSTNAT-режиме сгенерированный трафик помечается в ct mark, чтобы потом отбросить
ICMP time-exceeded для изменённых сессий:
```
ipt_add_del 1 POSTROUTING -t mangle -m mark --mark 0x40000000/0x40000000 -j CONNMARK --or-mark 0x40000000
ipt_add_del 1 INPUT   -p icmp -m icmp --icmp-type time-exceeded -m connmark --mark ... -j DROP
## 3. iptables-путь (FWTYPE=iptables)

Из `common/ipt.sh`. Обёртки над командами:
```
ipt()  { iptables $FW_EXTRA_PRE -C "$@" $FW_EXTRA_POST || iptables $FW_EXTRA_PRE -I "$@" $FW_EXTRA_POST; }
ipta() { iptables $FW_EXTRA_PRE -C "$@" $FW_EXTRA_POST || iptables $FW_EXTRA_PRE -A "$@" $FW_EXTRA_POST; }
```
Скрипт всегда сначала проверяет валидность через `-C`, а потом вставляет через `-I`
или дописывает через `-A`.

### Исходящий трафик (POSTROUTING, таблица mangle)

```
rule="$(ipt_mark_filter) -m mark ! --mark 0x40000000/0x40000000 $2 $IPSET_EXCLUDE dst -j NFQUEUE --queue-num $3 --queue-bypass"
ipt_add_del $1 POSTROUTING -t mangle $rule
```
Дословно:
```
iptables -t mangle -I POSTROUTING \
  -m mark ! --mark 0x40000000/0x40000000 \
  -p tcp -m set --match-set zport dst \
  -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:20 \
  -j NFQUEUE --queue-num 300 --queue-bypass
```
Где `IPSET_EXCLUDE="-m set ! --match-set nozapret"` — исключение не-Zapret адресов.

### Входящий трафик (реверс правила)

`reverse_nfqws_rule_stream` превращает правило для входящего направления:
```
s/-o /-i /g
s/--dport /--sport /g
s/ dst$/ src/
s/--connbytes-dir=original/--connbytes-dir=reply/g
s/-m mark ! --mark DESYNC_MARK\/DESYNC_MARK//g
```
Для входящего убирается фильтр по fwmark и меняются направление и connbytes-dir на `reply`.

### Порт-фильтры через ipset

`ipt_port_ipset` создаёт ipset типа `bitmap:port range 0-65535` и наполняет его
портами из `$NFQWS2_PORTS_TCP`, чтобы правило фаервола матчило по портам дёшево.

## 4. POSTNAT vs pre-nat

Из `config.default`:
```
# nftables only : set this to 0 to use pre-nat mode. default is post-nat.
# pre-nat mode disables some bypass techniques for forwarded traffic
# but allows to see client IP addresses in debug log
#POSTNAT=0
```
- **post-nat (дефолт)** — пакет уже после NAT, адрес клиента не виден,
  но доступны больше техник обхода для forward-трафика.
- **pre-nat** — видны адреса клиентов в debug-логу, но часть техник
  не работает для forward-трафика.

## 5. Сигналы nfqws2 (из `nfq2/nfqws.c`)

| Сигнал | Обработка |
|---|---|
| `SIGHUP` | `bReload=true` → в главном цикле `ReloadCheck()`: `ResetAllHostlistsModTime()` + `LoadAllHostLists()`, тоже для ipset. При сбое — `exit(200)`. **Горячая перезагрузка списков без разрыва сессий** |
| `SIGUSR1` | dump conntrack пула (`ConntrackPoolDump`) |
| `SIGUSR2` | dump hostfail pool по всем профилям + IP-кэш |
| `SIGINT` | `bQuit=true`, `lua_req_quit()` |
| `SIGTERM` | тоже остановка |

## 6. Защита от петли

Двойной уровень:
1. **В фаерволе:** правило содержит `-m mark ! --mark 0x40000000/0x40000000`
   (или `meta mark and 0x40000000 == 0` в nft) — сгенерированные пакеты не
   возвращаются в очередь.
2. **Внутри nfqws2:** `processPacketData`:
```c
if (*mark & params.desync_fwmark) {
    DLOG("ignoring generated packet\n");
    return VERDICT_PASS;
}
```

Опционально `FILTER_MARK` ограничивает, какой трафик вообще передавать:
```
#FILTER_MARK=0x10000000
```

## 7. Flow offloading

Из `config.default`:
```
# donttouch,none,software,hardware
FLOWOFFLOAD=donttouch
```
Скрипты создают цепочки `flow_offload`, `flow_offload_zapret`, `flow_offload_always`.
Для iptables availability проверяется через `grep FLOWOFFLOAD /proc/net/ip_tables_targets`.