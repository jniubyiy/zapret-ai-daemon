# Архитектура zapret2 (справка для zapret-ai-daemon)

Источник: https://github.com/bol-van/zapret2 (ветка `master`).
ВАЖНО: `bol-van/zapret` — это zapret **v1**, он в режиме EOL. Актуальный проект — отдельный репозиторий **`bol-van/zapret2`**.

## 1. Что такое zapret2

Автономное средство противодействия DPI, не требующее сторонних серверов.
Целевая платформа — маломощные embedded-устройства (OpenWrt-роутеры), также поддерживаются
десктопные Linux, FreeBSD, OpenBSD, Windows. macOS не поддерживается.

Отличие от zapret1: в nfqws1 стратегии десинхронизации зашиты в C-код.
В nfqws2 C-код оставляет только «инфраструктуру» (распознавание протоколов, реассемблинг,
дешифровка, управление профилями, хостлисты, ipset, фильтрация), а **воздействие на трафик
полностью перенесено в Lua**. Lua получает от C структурированное представление пакета
(дерево-«диссект», как в Wireshark), результаты реассемблинга/дешифровки TLS и QUIC,
и хелперы-функции для отправки пакетов, работы с бинарными данными, разбора TLS,
поиска маркер-позиций.

Побочный эффект: nfqws2 — это мультиплатформенный программируемый пакетный манипулятор.
На нём можно генерировать произвольный IPv4/IPv6 трафик, обфусцировать/шифровать его,
строить нестандартные протоколы и свои firewall/DPI.

## 2. Структура проекта (каталоги и бинарники)

| Путь | Назначение |
|---|---|
| `nfq2/` | Исходники и бинарник **nfqws2** (Linux/BSD/Android) и **winws2** (Windows/Cygwin). На BSD бинарник называется `dvtws2` |
| `tpws/` | **tpws** — прозрачный прокси уровня L7 (SOCKS/HTTP), альтернативный путь перехвата без NFQUEUE |
| `ip2net/` | Агрегация списка IP в CIDR-подсети (`--prefix-length=22-30 --v4-threshold=3/4`) |
| `mdig/` | Многопоточный резолвинг доменных имён (`MDIG_THREADS=30`) |
| `ipset/` | Скрипты создания/загрузки ipset и nfset, `get_*.sh`-загрузчики списков, `def.sh`, `clear_lists.sh` |
| `common/` | Shell-инфраструктура: `base.sh`, `installer.sh`, `nft.sh`, `ipt.sh`, `fwtype.sh`, `list.sh`, `elevate.sh`, `virt.sh`, `linux_iphelper.sh` |
| `lua/` | Lua-библиотеки стратегий (см. раздел 4) |
| `files/fake/` | Бинарные блобы-слепки пакетов для генерации фейков (см. раздел 5) |
| `files/huawei/` | Блобы для модемов/роутеров Huawei |
| `init.d/` | Init-скрипты (sysv, openwrt procd) и systemd-юниты |
| `docs/` | `manual.md` (522 KB, основной мануал), `manual.en.md`, `readme.md`, `changes.txt`, `compile/` |
| `binaries/` | Готовые собранные бинарники |
| `config.default` | Шаблон конфигурации (`FWTYPE`, `NFQWS2_OPT`, `MODE_FILTER`, `DESYNC_MARK` и т.д.) |
| `install_easy.sh`, `install_prereq.sh`, `uninstall_easy.sh`, `blockcheck.sh` | Установка и проверка провайдера |

## 3. Схема обработки трафика (Linux)

1. `nftables` (или `iptables` + `NFQUEUE`) правилом `queue` отправляет выбранный трафик
   (обычно tcp 80,443 и udp 443) в очередь NFQUEUE с номером `--qnum` (по умолчанию 300).
2. `nfqws2` читает пакет из очереди через **libnetfilter_queue**, диссектирует его,
   прогоняет через conntrack-пул, при необходимости реассембливает и дешифрует (TLS/QUIC).
3. Профиль (`--new`/`--name`) определяет, применять ли десинхронизацию: фильтрация по
   `--filter-tcp/--filter-udp/--filter-icmp/--filter-ipp/--filter-l7`, по `--hostlist*`,
   по `--ipset*`.
4. Для каждой `--lua-desync=func:args` вызывается Lua-функция-стратегия. Она возвращает
   вердикт: `VERDICT_PASS` (ничего не делать), `VERDICT_MODIFY` (изменённый пакет отправить
   обратно в стек), `VERDICT_DROP` (отбросить), либо сама шлёт пакеты через rawsend-хелперы.
5. Сгенерированные пакеты помечаются fwmark (`DESYNC_MARK=0x40000000`, postnat `0x20000000`),
   чтобы nfqws2 их не перехватил повторно (защита от петли).

Сигналы nfqws2: `SIGHUP` — перезагрузить хостлисты и ipset **без перезапуска процесса**
(критично для нашего демона!), `SIGUSR1` — dump conntrack, `SIGUSR2` — dump hostfail pool
и IP-кэш, `SIGINT`/`SIGTERM` — остановка.

## 4. Lua-движок и библиотеки стратегий

Движок: **LuaJIT 2.1 (Lua 5.1)** вкомпилирован в nfqws2 (`LUA_JIT=1` по умолчанию,
флаг `-DLUAJIT`, линковка `-lluajit-5.1`). Если LuaJIT не найден — Makefile падает на
поиск обычной Lua 5.5 (`LUA_VER?=5.5`).

Загрузка скриптов: `--lua-init=@<файл>|<lua_текст>` (порядок сохранения, поддерживаются
gzipped-файлы). Стратегии вызываются: `--lua-desync=func1:arg1[=val1]:arg2[=val2]`
(несколько `--lua-desync` в профиле = конвейер).

Блобы передаются в Lua через `--blob=<имя_переменной>:[+ofs]@<файл>|0xHEX`.

Проверка совместимости: `zapret-lib.lua` требует `NFQWS2_COMPAT_VER == 6` —
**нельзя смешивать lua-скрипты и бинарник из разных релизов**.

### Состав `lua/`

| Файл | Размер | Назначение |
|---|---|---|
| `zapret-lib.lua` | 96 KB | Базовая библиотека: хелперы, `pass`, `luaexec`, `pktdebug`, `argdebug`, `posdebug`, `detect_payload_str`, `instance_cutoff_shim`, `pos_get`, `conntrack_feed`, `rawsend_payload_segmented`, `resolve_range`, `ipfrag2`, `wsize_rewrite`, `pattern`, `hexdump_dlog` |
| `zapret-antidpi.lua` | 55 KB | Основные стратегии атаки на DPI: `drop`, `dup`, `fake`, `split`, `disorder`, `multisplit`, `multidisorder`, `fakedsplit`, `fakeddisorder`, `hostfakesplit`, `tcpseg`, `oob` |
| `zapret-auto.lua` | 21 KB | Автоматический перебор/подбор стратегий |
| `zapret-obfs.lua` | 21 KB | Обфускация и шифрование: `wgobfs` (AES-GCM поверх WireGuard), `udp2icmp` (UDP в ICMP echo code 199), `ippxor`, `dataxor`, `synhide` |
| `zapret-pcap.lua` | 1.4 KB | Дамп пакетов в pcap |
| `zapret-tests.lua` | 37 KB | Тест-кейсы стратегий |

### Стандартные аргументы desync-функций (из `zapret-antidpi.lua`)

- направление: `dir=in|out|any`
- fooling: `ip_ttl=N`, `ip6_ttl=N`, `ip_autottl=delta,min-max`, `ip6_autottl=...`,
  `ip6_hopbyhop[=hex]`, `ip6_hopbyhop2`, `ip6_destopt`, `ip6_destopt2`, `ip6_routing`,
  `ip6_ah`, `tcp_seq=N`, `tcp_ack=N`, `tcp_ts=N`, `tcp_md5[=hex]`,
  `tcp_flags_set=<list>`, `tcp_flags_unset=<list>`, `tcp_ts_up`, `tcp_nop_del`,
  `fool=<custom_fool_function>`
- реконструкция: `badsum` (невалидная L4-контрольная сумма), `keepsum`
- rawsend: `repeats=N`, `ifout=<iface>`, `fwmark=<mark>`
- payload: `payload=<список типов>` (`all`, `~empty`, `tls_client_hello`, `http_req`,
  `quic_initial`, `wireguard_initiation`, `dht`, `discord_ip_discovery`, `stun`, ...)
- ip_id: `ip_id=seq|rnd|zero|none`, `ip_id_conn`
- ipfrag: `ipfrag[=func]`, `ipfrag_disorder`, `ipfrag_pos_tcp` (default 32),
  `ipfrag_pos_udp` (default 8), `ipfrag_pos_icmp` (default 8), `ipfrag_pos`, `ipfrag_next`

### C-функции, экспортируемые в Lua (`nfq2/lua.c`, 119 KB)

- логгинг: `DLOG`, `DLOG_ERR`, `DLOG_CONDUP`
- битовые: `bitand`, `bitor`, `bitxor`, `bitnot`, `bitlshift`, `bitrshift` (48-бит)
- числа: `u8/u16/u32/u64`, `bu8/bu16/bu32/bu64`, `swapX`, `uXadd`, `divint`
- случайность/крипто: `brandom`, `bcryptorandom`, `parse_hex`, `hash`, `aes`, `aes_gcm`,
  `aes_ctr`, `hkdf`
- компрессия: `gzip`, `gunzip`
- системные: `uname`, `clock_gettime`, `getpid`, `gettid`, `stat`, `time`
- пакеты: `dissect`, `dissect_hdr`, `reconstruct_dissect`, `reconstruct_hdr`,
  `instance_cutoff`, `conntrack_feed`, `pos_get`, `rawsend_*`
- TLS/QUIC-разбор, разбор TCP-опций (`find_tcp_option`, `TCP_KIND_SCALE`)

## 5. Блобы `files/fake/*.bin` (полный список, 50 шт.)

`bgp_open`, `bitcoin`, `dht_find_node`, `dht_get_peers`,
`discord-ip-discovery-with-port`, `discord-ip-discovery-without-port`, `dns`,
`dtls_clienthello_w3_org`, `dtls_serverhello`, `http_iana_org`,
`isakmp_initiator_request`, `ntp4`,
`quic2_example_com`, `quic_initial_facebook_com`, `quic_initial_facebook_com_quiche`,
`quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_1`,
`quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_2`,
`quic_initial_rr2---sn-gvnuxaxjvh-o8ge_googlevideo_com`,
`quic_initial_rutracker_org`, `quic_initial_rutracker_org_kyber_1`,
`quic_initial_rutracker_org_kyber_2`, `quic_initial_vk_com`,
`quic_initial_www_google_com`, `quic_short_header`,
`rdp`, `rtsp_options`, `sip_register`, `smtp_ehlo`, `snmp_get_next_request`, `stun`,
`tls_alert`, `tls_clienthello_google_com_tlsrec`, `tls_clienthello_gosuslugi_ru`,
`tls_clienthello_iana_org`, `tls_clienthello_iana_org_bigsize`,
`tls_clienthello_rutracker_org_kyber`, `tls_clienthello_sberbank_ru`,
`tls_clienthello_vk_com`, `tls_clienthello_vk_com_kyber`, `tls_clienthello_www_google_com`,
`tls_serverhello_google_com_tls13`,
`wireguard_initiation`, `wireguard_response`,
`zero_256`, `zero_512`, `zero_1024`

Также доступны псевдоблобы: `0xHEX` прямо в аргументе, и `fake_default_http`.

## 6. Системные зависимости сборки (Linux)

Из `nfq2/Makefile`:

```
LIBS_LINUX = -lz -lnetfilter_queue -lnfnetlink -lmnl -lm
LIBS_SYSTEMD = -lsystemd        # цель `make systemd`
```

Соответствующие Debian-пакеты (Development):

| Пакет | Что даёт |
|---|---|
| `libluajit-5.1-dev` | LuaJIT 2.1 / Lua 5.1 (основной вариант) |
| `liblua5.4-dev` (или lua 5.5) | запасной вариант, если LuaJIT не найден |
| `libnetfilter-queue-dev` | `libnetfilter_queue` — приём/возврат пакетов из NFQUEUE |
| `libnfnetlink-dev` | `libnfnetlink` — netlink-обмен с подсистемой nfnetlink |
| `libmnl-dev` | `libmnl` — минималистичный netlink-сокет |
| `zlib1g-dev` | `libz` — gzip-сжатие хостлистов и блобов |
| `libcap-dev` | POSIX caps (`CAP_NET_ADMIN`, `CAP_NET_RAW`) для drop-privileges |
| `libsystemd-dev` | `sd_notify` для systemd-юнита (опционально) |
| `nftables` / `iptables` | правила `queue` в ядре |
| `build-essential`, `pkg-config`, `git` | сборка |

Флаги сборки: `-std=gnu99 -Os -flto=auto -ffunction-sections -fdata-sections -fPIE -pie`,
линковка `-Wl,--gc-sections`, strip `-s`. Для экспорта Lua-символов используется
`-Wl,--dynamic-list=luaexport.txt` (`LUAEXPORT=1`).

Цели Makefile: `all` (nfqws2), `ubsan`, `systemd`, `android`, `bsd` (dvtws2),
`cygwin32`/`cygwin64` (winws2).

## 7. Ключевые опции nfqws2 для генерации конфига

Профили и фильтры:
```
--new[=name]      --skip      --name=<name>
--template[=name] --import=<name>   --cookie[=<string>]
--filter-l3=ipv4|ipv6
--filter-tcp=[~]port1[-port2]|*     --filter-udp=...   --filter-icmp=type[:code]|*
--filter-ipp=proto|*                --filter-l7=proto[,proto]
--hostlist=<file>                   --hostlist-domains=<list>
--hostlist-exclude=<file>           --hostlist-exclude-domains=<list>
--hostlist-auto=<file>              --hostlist-auto-fail-threshold=<int>   (default 3)
--hostlist-auto-fail-time=<int>     (default 60)
--hostlist-auto-retrans-threshold=<int>  (default 3)
--hostlist-auto-retrans-reset=[0|1]      (default 1)
--hostlist-auto-retrans-maxseq=<int>     (default 32768)
--ipset=<file>                      --ipset-ip=<list>
--ipset-exclude=<file>              --ipset-exclude-ip=<list>
```

Движок и Lua:
```
--qnum=<int>            номер NFQUEUE (default 300)
--lua-init=@<file>|<lua_text>
--lua-desync=func:arg[=val]:...
--lua-gc=<int>          период сборщика мусора, сек
--blob=<name>:[+ofs]@<file>|0xHEX
--writable[=<dir>]      каталог для записи Lua-скриптов (env WRITABLE)
--dry-run               проверка опций без запуска (LUA-валидность не проверяется)
--in-range=a|b|c        направление входящего трафика
--out-range=a|b|c       направление исходящего
--payload=<list>        типы пейлоадов профиля
--server                серверный режим
--user=<user>           drop privileges
```

## 8. Практические выводы для zapret-ai-daemon

1. **Не нужен `systemctl reload-or-restart` на каждое правило.** nfqws2 умеет `SIGHUP` —
   перезагрузка хостлистов и ipset на лету. В `applier.rs::sync_zapret_config` вместо
   `reload-or-restart` следует слать `kill -HUP $(pidof nfqws2)` (или `systemctl reload zapret2`,
   если в юните объявлен `ReloadSignal=HUP`). Это уберёт разрыв всех активных соединений.
2. **`--hostlist-auto` — готовый аналог нашей логики `fail_count >= 3`.** В nfqws2 уже есть
   детектор неудач по ретрансмиссиям/таймаутам с автодобавлением домена в лист. Наш демон
   может либо использовать `--hostlist-auto`, либо писать в тот же файл, что использует nfqws2.
3. **Имена блобов в `applier.rs` должны совпадать с каталогом блобов.** Сейчас используются
   `quic_initial_www_google_com.bin`, `tls_clienthello_www_google_com.bin`,
   `tls_clienthello_max_ru.bin`, `stun.bin`, `ACTIVE_GAME_UDP.bin`.
   В гитхабовом `files/fake/` реально существуют: `quic_initial_www_google_com`,
   `tls_clienthello_www_google_com`, `stun`. **НЕ существуют там**:
   `tls_clienthello_max_ru.bin` и `ACTIVE_GAME_UDP.bin`.
   **ФИКС (20.12.2026):** оба эти блоба **есть** в Windows-установке
   `C:\Zapret\Dev\bin\`, как и много дргих нумерованных/RU слепков
   (`tls_clienthello_1..18`, `quic_1..7`, `fake_tls_1..8` и т.д.).
   Значит при генерации конфига надобно яно указывать каталог блобов:
   гитхабовый `files/fake/` или `Dev\bin`. Полныый список `Dev\bin` (100 файлов) —
   в `.clinerules\база знаний zapret2\05-методы-модификации-трафика.md` раздел 13.1.
4. `--lua-init=@lua/zapret-lib.lua` требует абсолютный или корректный относительный путь;
   в `config.default` используется `$ZAPRET_BASE`. У нас захардкожено `@lua/...` —
   нужно `@/opt/zapret2/lua/...`.
5. Стратегия `--lua-desync=pass` (`pass_clean`) корректна — функция `pass` есть в `zapret-lib.lua`.
6. `--out-range=-d8` / `<n4` / `<n3` — формат направлений нужно сверять с разделом
   «Общие принципы задания параметров» мануала.
7. Вердикты Lua: `VERDICT_PASS`, `VERDICT_MODIFY`, `VERDICT_DROP`.
8. `NFQWS2_COMPAT_VER` должен совпадать между бинарником и lua-скриптами (сейчас 6).

## 9. Связь с сервером

По скилу `debian-server`: Debian 12, 192.168.1.110, пользователь `ad`/`ad`, root `123`.
Ожидается, что zapret2 собран в `/opt/zapret2` (см. `RuleApplier::new("/opt/zapret2")`
в `main.rs`). Проверка фактического состояния сервера пока не выполнена:
неинтерактивный SSH с паролем требует `sshpass`/`plink` (в системе отсутствуют),
а ключ `%USERPROFILE%\.ssh\id_ed25519` создан, но не скопирован на сервер.