# nfqws2 — полный список опций и конфигурация

Бинарник: `/opt/zapret2/nfq2/nfqws2` (в репозитории — `nfq2/`, цель `make all`).
Имя процесса задается в `nfq2/params.c`: `progname = "nfqws2"` на Linux,
`"dvtws2"` на BSD, `"winws2"` на Cygwin.

## 1. Общие принципы

- Опции парсятся по порядку. **Всё после `--new` относится к новому профилю.**
- Конфиг можно подавать файлом (максимум `MAX_CONFIG_FILE_SIZE = 16384` байт).
- `--dry-run` проверяет опции без запуска. **Валидность Lua-кода не проверяется.**
- Скрипты валидируют через `dry_run_nfqws_`:
  ```
  "$ZAPRET_BASE/nfq2/nfqws2" --dry-run ${WS_USER:+--user=$WS_USER} "$@"
  ```

## 2. ПРОФИЛИ и МУЛЬТИ-СТРАТЕГИЯ

```
--new[=name]        ; начало нового профиля, опционально имя
--skip              ; игнорировать профиль
--name=<name>       ; установить имя профиля
--template[=<name>] ; использовать профиль как шаблон
--cookie[=<string>] ; строка, передаваемая каждому инстансу профиля в Lua (desync.cookie)
--import=<name>     ; копировать настройки из шаблона с полным замещением
```

## 3. ФИЛЬТРЫ ПРОФИЛЯ

```
--filter-l3=ipv4|ipv6                       ; версия IP
--filter-tcp=[~]port1[-port2]|*             ; порты TCP, ~ = негия
--filter-udp=[~]port1[-port2]|*             ; порты UDP
--filter-icmp=type[:code]|*                 ; ICMP type и code
--filter-ipp=proto|*                        ; номера raw IP протоколов
--filter-l7=proto[,proto]                   ; L7-протоколы потока (см. раздел 7)
```
Важно из справки: «setting tcp filter and not setting others denies others» —
если задан только `--filter-tcp`, остальные направления отклоняются.

### Фильтры по спискам

```
--hostlist=<filename>                       ; включающий список доменов из файла
--hostlist-domains=<domain_list>            ; фиксированный список доменов через запятую
--hostlist-exclude=<filename>               ; исключающий список доменов
--hostlist-exclude-domains=<domain_list>
--hostlist-auto=<filename>                  ; автопополняемый по обратной связи включающий лист
--hostlist-auto-fail-threshold=<int>        ; дефолт 3
--hostlist-auto-fail-time=<int>             ; дефолт 60 сек
--hostlist-auto-retrans-threshold=<int>     ; дефолт 3
--hostlist-auto-retrans-reset=[0|1]         ; дефолт 1 (слать RST ретрансмиттеру)
--hostlist-auto-retrans-maxseq=<int>        ; дефолт 32768
--hostlist-auto-incoming-maxseq=<int>       ; дефолт 4096
--ipset=<filename>                          ; включающий список IP/подсетей (смешанный v4+v6)
--ipset-ip=<ip_list>                        ; фиксированный список IP через запятую
--ipset-exclude=<filename>                  ; исключающий список IP
--ipset-exclude-ip=<ip_list>
```

## 4. ДЕСИНХРОНИЗАЦИЯ И LUA

```
--lua-init=@<filename>|<lua_text>   ; загрузить Lua-программу. Порядок сохранения.
                                    ; поддерживаются gzipped-файлы. Multiple allowed.
--lua-desync=func:arg1[=val1]:...   ; вызов Lua-стратегии. Multiple = конвейер.
--lua-gc=<int>                      ; интервал сборщика мусора, сек. 0 = отключить
--blob=<item_name>:[+ofs]@<filename>|0xHEX  ; загрузить блоб в Lua-переменную
--writable[=<dir_name>]             ; каталог для записи Lua-скриптов (env WRITABLE)
```

Формат аргумента `--lua-desync`: `имя_функции:арг1=вал1:арг2=вал2:...`
(двойнеточие — разделитель аргументов, двоеточие внутри аргумента — разделитель имя=значение).

## 5. НАПРАВЛЕНИЯ И РЕЖИМЫ

```
--in-range=a|b|c...    ; какие входящие пакеты обрабатывать
--out-range=a|b|c...   ; какие исходящие пакеты обрабатывать
--payload=<list>       ; типы пейлоадов профиля (см. раздел 7)
--server               ; серверный режим
--qnum=<int>           ; номер NFQUEUE (в скриптах дефолт 300)
--user=<user>          ; drop privileges после инициализации
--bind-fix4 / --bind-fix6
--dry-run
```
Примеры из документации: `--in-range=a`, `--out-range=a`,
`--out-range=-d8`, `--in-range=a --out-range=a`.
Точный синтаксис символов — см. раздел «Общие принципы задания параметров» в `docs/manual.md`.

## 6. ОТЛАДКА И СЛУЖЕБНОЕ

```
--debug[=<target>]     ; отладка (консоль/файл/syslog/android)
--fuzz=<int>           ; фаззинг пакетов
--pidfile=<path>
--daemon
--no-sandbox / --no-lua-mods
```
Сигналы: `SIGHUP` (горячая перезагрузка списков), `SIGUSR1` (conntrack dump),
`SIGUSR2` (hostfail pool + IP-кэш), `SIGINT`/`SIGTERM` (остановка).

## 7. L7-протоколы и типы пейлоадов (точне из `nfq2/protocol.h`)

### `t_l7proto` — для `--filter-l7` (порядок значим)

```
L7_ALL=0, L7_UNKNOWN, L7_KNOWN, L7_HTTP, L7_TLS, L7_DTLS, L7_QUIC,
L7_WIREGUARD, L7_DHT, L7_DISCORD, L7_STUN, L7_XMPP, L7_DNS,
L7_MTPROTO, L7_BT, L7_UTP_BT, L7_LAST
```
Значит в `--filter-l7`: `http`, `tls`, `dtls`, `quic`, `wireguard`, `dht`,
`discord`, `stun`, `xmpp`, `dns`, `mtproto`, `bt`, `utp_bt`.

### `t_l7payload` — для `--payload=` и аргумента `payload=` в стратегиях

```
L7P_ALL=0, L7P_UNKNOWN, L7P_EMPTY, L7P_KNOWN, L7P_IPV4, L7P_IPV6, L7P_ICMP,
L7P_HTTP_REQ, L7P_HTTP_REPLY,
L7P_TLS_CLIENT_HELLO, L7P_TLS_SERVER_HELLO,
L7P_DTLS_CLIENT_HELLO, L7P_DTLS_SERVER_HELLO,
L7P_QUIC_INITIAL,
L7P_WIREGUARD_INITIATION, L7P_WIREGUARD_RESPONSE, L7P_WIREGUARD_COOKIE,
L7P_WIREGUARD_KEEPALIVE, L7P_WIREGUARD_DATA,
L7P_DHT, L7P_DISCORD_IP_DISCOVERY, L7P_STUN,
L7P_XMPP_STREAM, L7P_XMPP_STARTTLS, L7P_XMPP_PROCEED, L7P_XMPP_FEATURES,
L7P_DNS_QUERY, L7P_DNS_RESPONSE,
L7P_MTPROTO_INITIAL, L7P_BT_HANDSHAKE, L7P_UTP_BT_HANDSHAKE
```
Значит в строке: `all`, `unknown`, `empty`, `~empty`, `known`, `ipv4`, `ipv6`,
`icmp`, `http_req`, `http_reply`, `tls_client_hello`, `tls_server_hello`,
`dtls_client_hello`, `dtls_server_hello`, `quic_initial`,
`wireguard_initiation`, `wireguard_response`, `wireguard_cookie`,
`wireguard_keepalive`, `wireguard_data`, `dht`, `discord_ip_discovery`, `stun`,
`xmpp_stream`, `xmpp_starttls`, `xmpp_proceed`, `xmpp_features`,
`dns_query`, `dns_response`, `mtproto_initial`, `bt_handshake`, `utp_bt_handshake`.

## 8. МАРКЕРЫ ПОЗИЦИЙ (для split/disorder)

Из `t_marker` в `nfq2/protocol.h`:
```
PM_ABS=0        ; абсолютная позиция
PM_HOST         ; начало хоста
PM_HOST_END     ; конец хоста
PM_HOST_SLD     ; первый уровень домена
PM_HOST_MIDSLD  ; середина домена
PM_HOST_ENDSLD  ; конец SLD
PM_HTTP_METHOD  ; конец HTTP-метода
PM_EXT_LEN      ; длина расширения
PM_SNI_EXT      ; SNI-расширение
```
В строке используются как `host`, `endhost`, `sld`, `midsld`, `endsld`,
`method`, `extlen`, `sniext`, либо число. Комбинации через запятую:
`--lua-desync=multisplit:pos=method+2`, `pos=1,midsld`.

## 9. Блобы — полный список `files/fake/` (50 шт.)

```
bgp_open, bitcoin, dht_find_node, dht_get_peers,
discord-ip-discovery-with-port, discord-ip-discovery-without-port, dns,
dtls_clienthello_w3_org, dtls_serverhello, http_iana_org,
isakmp_initiator_request, ntp4,
quic2_example_com, quic_initial_facebook_com, quic_initial_facebook_com_quiche,
quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_1,
quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_2,
quic_initial_rr2---sn-gvnuxaxjvh-o8ge_googlevideo_com,
quic_initial_rutracker_org, quic_initial_rutracker_org_kyber_1,
quic_initial_rutracker_org_kyber_2, quic_initial_vk_com,
quic_initial_www_google_com, quic_short_header,
rdp, rtsp_options, sip_register, smtp_ehlo, snmp_get_next_request, stun,
tls_alert, tls_clienthello_google_com_tlsrec, tls_clienthello_gosuslugi_ru,
tls_clienthello_iana_org, tls_clienthello_iana_org_bigsize,
tls_clienthello_rutracker_org_kyber, tls_clienthello_sberbank_ru,
tls_clienthello_vk_com, tls_clienthello_vk_com_kyber, tls_clienthello_www_google_com,
tls_serverhello_google_com_tls13,
wireguard_initiation, wireguard_response,
zero_256, zero_512, zero_1024
```

### Встроенные блобы (не требуют файла)

- `0xHEX` — прямо в аргументе: `--blob=myname:0x00112233`
- `fake_default_http` — HTTP GET-запрос на `www.iana.org`
  (задан в `nfq2/params.c` как `fake_http_request_default`)
- `fake_default_tls` — TLS ClientHello с SNI `www.microsoft.com`, 680 байт
  (`fake_tls_clienthello_default[680]` в `nfq2/params.c`)
- `fake_default_quic`

## 10. config.default — полные дефолты (Linux-релевантные)

```
TMPDIR=/opt/zapret2/tmp            # если /tmp мала
WS_USER=nobody                     # пользователь для даемонов
FWTYPE=iptables|nftables           # тип фаервола
POSTNAT=0                          # nftables only: 0 = pre-nat
SET_MAXELEM=522288
IPSET_OPT="hashsize 262144 maxelem $SET_MAXELEM"
IPSET_HOOK="/etc/zapret2.ipset.hook"
IP2NET_OPT4="--prefix-length=22-30 --v4-threshold=3/4"
IP2NET_OPT6="--prefix-length=56-64 --v6-threshold=5"

AUTOHOSTLIST_INCOMING_MAXSEQ=4096
AUTOHOSTLIST_RETRANS_MAXSEQ=32768
AUTOHOSTLIST_RETRANS_RESET=1
AUTOHOSTLIST_RETRANS_THRESHOLD=3
AUTOHOSTLIST_FAIL_THRESHOLD=3
AUTOHOSTLIST_FAIL_TIME=60
AUTOHOSTLIST_UDP_IN=1
AUTOHOSTLIST_UDP_OUT=4
AUTOHOSTLIST_DEBUGLOG=0

MDIG_THREADS=30
MDIG_EAGAIN=10
MDIG_EAGAIN_DELAY=500
GZIP_LISTS=1
LISTS_RELOAD="pfctl -f /etc/pf.conf"   # или "-" для отключения

DESYNC_MARK=0x40000000
DESYNC_MARK_POSTNAT=0x20000000
FILTER_MARK=0x10000000

NFQWS2_ENABLE=0
NFQWS2_PORTS_TCP=80,443
NFQWS2_PORTS_UDP=443
NFQWS2_TCP_PKT_OUT=20
NFQWS2_TCP_PKT_IN=10
NFQWS2_UDP_PKT_OUT=5
NFQWS2_UDP_PKT_IN=3
#NFQWS2_PORTS_TCP_KEEPALIVE=80
#NFQWS2_PORTS_UDP_KEEPALIVE=
NFQWS2_OPT="..."                    # см. раздел 11

MODE_FILTER=none|ipset|hostlist|autohostlist
FLOWOFFLOAD=donttouch|none|software|hardware
IFACE_LAN / IFACE_WAN / IFACE_WAN6
INIT_APPLY_FW=1
DISABLE_IPV4 / DISABLE_IPV6=1
FILTER_TTL_EXPIRED_ICMP=1
GETLIST=get_user.sh|get_antizapret.sh|get_combined.sh|get_reestr.sh|get_hostlist.sh
```

## 11. Эталонный NFQWS2_OPT из config.default

```
--filter-tcp=80 --filter-l7=http <HOSTLIST> --payload=http_req
   --lua-desync=fake:blob=fake_default_http:tcp_md5
   --lua-desync=multisplit:pos=method+2 --new
--filter-tcp=443 --filter-l7=tls <HOSTLIST> --payload=tls_client_hello
   --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000
   --lua-desync=multidisorder:pos=1,midsld --new
--filter-udp=443 --filter-l7=quic <HOSTLIST_NOAUTO> --payload=quic_initial
   --lua-desync=fake:blob=fake_default_quic:repeats=6
```
Плейсхолдеры `<HOSTLIST>` и `<HOSTLIST_NOAUTO>` подставляются скриптами из
каталога `ipset/`. `<HOSTLIST_NOAUTO>` дописывает `ipset/zapret-hosts-auto.txt`
как обычны лист. Если `MODE_FILTER` не удовлетворяет — маркеры заменяются на пустую строку.

## 12. Зависимости сборки (Linux)

Из `nfq2/Makefile`:
```
LIBS_LINUX    = -lz -lnetfilter_queue -lnfnetlink -lmnl -lm
LIBS_SYSTEMD  = -lsystemd          # цель `make systemd`
LIBS_BSD      = -lz -lm
```

Debian-пакеты:
| Пакет | Что даёт |
|---|---|
| `libluajit-5.1-dev` | LuaJIT 2.1 / Lua 5.1 (основной вариант, `LUA_JIT?=1`) |
| `liblua5.4-dev` или lua 5.5 | fallback, если LuaJIT не найден (`LUA_VER?=5.5`) |
| `libnetfilter-queue-dev` | `libnetfilter_queue` — приём/возврат пакетов из NFQUEUE |
| `libnfnetlink-dev` | `libnfnetlink` — netlink-обмен с nfnetlink |
| `libmnl-dev` | `libmnl` — минималистичный netlink-сокет |
| `zlib1g-dev` | `libz` — gzip-сжатие хостлистов и блобов |
| `libcap-dev` | POSIX caps (в Makefile не линкуется; для drop-privileges) |
| `libsystemd-dev` | `sd_notify` для systemd-юнита (опционально) |
| `nftables` / `iptables` | правила `queue` в ядре |
| `build-essential`, `pkg-config`, `git` | сборка |

Флаги: `-std=gnu99 -Os -flto=auto -ffunction-sections -fdata-sections -fPIE -pie`,
линковка `-Wl,--gc-sections`, strip `-s`. Экспорт Lua-символов:
`-Wl,--dynamic-list=luaexport.txt` при `LUAEXPORT=1`.

Цели Makefile: `all` (nfqws2), `ubsan`, `systemd`, `android`, `bsd` (dvtws2),
`cygwin32`/`cygwin64` (winws2).