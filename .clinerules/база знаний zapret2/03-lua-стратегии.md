# Lua-стратегии zapret2

## 1. Движок

**LuaJIT 2.1 (Lua 5.1)**, вкомпилирован в nfqws2.
В `nfq2/Makefile`: `LUA_JIT?=1`, флаг `-DLUAJIT`, линковка `-lluajit-5.1`.
Если LuaJIT не найден — fallback на обычную Lua (`LUA_VER?=5.5`).

В `nfq2/lua.h`:
```c
#ifdef LUAJIT
#include <luajit.h>
#else
#include <lua.h>
#endif
#include <lualib.h>
#include <lauxlib.h>
```

## 2. Загрузка и вызов

```
--lua-init=@/opt/zapret2/lua/zapret-lib.lua     # базовая библиотека (обязательна)
--lua-init=@/opt/zapret2/lua/zapret-antidpi.lua # стратегии атаки
--lua-desync=fake:blob=...:tcp_md5              # стратегия 1
--lua-desync=multisplit:pos=method+2            # стратегия 2 (конвейер)
```
Порядок `--lua-init` сохраняется. Multiple `--lua-desync` в профиле = конвейер,
каждая стратегия может готовить данные для следущей.

### Версия совместимости

`lua/zapret-lib.lua`, первые строки:
```lua
NFQWS2_COMPAT_VER_REQUIRED=6
if NFQWS2_COMPAT_VER~=NFQWS2_COMPAT_VER_REQUIRED then
    error("Incompatible NFQWS2_COMPAT_VER. Use pktws and lua scripts from the same release !")
end
```
В `nfq2/nfqws.h`: `#define LUA_COMPAT_VER 6`.
**Нельзя смешивать lua-скрипты и бинарник из разных релизов.**

## 3. Прототип Lua desync функции

```lua
function my_strategy(ctx, desync)
    -- ctx    : служебный контекст (может быть nil при оркестрации инстансов)
    -- desync : таблица с данными пакета и аргументами
    return VERDICT_PASS   -- или VERDICT_MODIFY / VERDICT_DROP / nil
end
```

### Вердикты (точне из `nfq2/darkmagic.h`)

```
VERDICT_PASS          = 0   ; ничего не делать, пакет идёт как есть
VERDICT_MODIFY        = 1   ; вернуть изменённый пакет в сетевой стек
VERDICT_DROP          = 2   ; отбросить пакет
VERDICT_MASK          = 3
VERDICT_PRESERVE_NEXT = 4   ; сохранить next-протокол в IPv6
VERDICT_NOCSUM        = 8   ; не пересчитывать контрольную сумму
```
`nil` эквивалентен `VERDICT_PASS` для старых версий.

## 4. Структура таблицы `desync`

| Поле | Назначение |
|---|---|
| `desync.arg` | таблица аргументов из `--lua-desync=func:k=v:...` |
| `desync.dis` | диссект пакета: `.ip`, `.ip6`, `.tcp`, `.udp`, `.icmp`, `.payload` |
| `desync.track` | conntrack: позиции сессии, `.pos.dt`, `.lu_state` |
| `desync.l7payload` | опознанный тип пейлоада (строка) |
| `desync.reasm_data` | реассемблированные данные (многопакетные пейлоады) |
| `desync.decrypt_data` | дешифрованные данные (TLS/QUIC) |
| `desync.outgoing` | `true` если пакет исходящий |
| `desync.func_instance` | строка `имя_функции_N_M` — уникатный инстанс |
| `desync.cookie` | строка из `--cookie=` профиле |

### Диссект `desync.dis`

Из `struct dissect` в `nfq2/darkmagic.h`:
```c
struct dissect {
    const uint8_t *data_pkt;  size_t len_pkt;
    const struct ip *ip;      const struct ip6_hdr *ip6;
    size_t len_l3;            uint8_t proto;
    const struct tcphdr *tcp; const struct udphdr *udp;
    const struct icmp46 *icmp;
    size_t len_l4;            size_t transport_len;
    const uint8_t *data_payload;  size_t len_payload;
    bool frag;                uint16_t frag_off;
};
```
В Lua: `dis.tcp.th_seq`, `th_ack`, `th_flags`, `th_win`, `options[]`,
`dis.ip.ip_ttl`, `dis.ip6.ip6_hlim`, `dis.payload`.

## 5. C-функции, экспортируемые в Lua (из `nfq2/lua.c`, 119 KB)

### Логгинг
`DLOG(s)`, `DLOG_ERR(s)`, `DLOG_CONDUP(s)`

### Битовые операции (48-битный диапазон)
`bitand(...)`, `bitor(...)`, `bitxor(...)`, `bitnot(v)`,
`bitlshift(v,shift)`, `bitrshift(v,shift)`

### Числа и конвертации
`u8/u16/u32/u64(str)`, `bu8/bu16/bu32/bu64(v)`, `swapX(v)`, `uXadd(a,b)`, `divint(a,b)`

### Случайность и криптография
`brandom(n)`, `bcryptorandom(n)`, `parse_hex(s)`,
`hash(algo, data)`, `aes(...)`, `aes_gcm(enc,key,iv,data,ad)`,
`aes_ctr(...)`, `hkdf(algo,salt,secret,info,len)`

### Компрессия
`gzip(data)`, `gunzip(data)`

### Системные
`uname()`, `clock_gettime()`, `getpid()`, `gettid()`, `stat(path)`, `time()`

### Пакеты и реконструкция
`dissect(...)`, `dissect_hdr(...)`,
`reconstruct_dissect(idx, opts)`, `reconstruct_hdr(...)`,
`instance_cutoff(ctx, dir)`, `conntrack_feed(dis)`,
`pos_get(desync, pos, reverse)`,
`rawsend_payload_segmented(desync, data, offset, opts)`,
`rawsend_dissect(dis, opts)`,
`resolve_range(data, l7payload, poslist)`

### Прочее
`find_tcp_option(options, kind)`, `deepcopy(t)`, `pattern(b,n,count)`,
`hexdump_dlog(data)`, `var_debug(t)`

## 6. Базовые функции `zapret-lib.lua` (96 KB)

| Функция | Назначение |
|---|---|
| `pass(ctx, desync)` | ничего не делать (используется как «чистый пропуск») |
| `luaexec(ctx, desync)` | выполнить произвольный Lua-код из аргумента `code=` |
| `pktdebug` / `argdebug` / `posdebug` | отладочный дамп |
| `detect_payload_str(ctx, desync)` | искать подстроку в `reasm_data`/`payload` и ставить `l7payload` |
| `instance_cutoff_shim(ctx, desync, dir)` | эмуляция cutoff при оркестрации инстансов |
| `resolve_range(data, l7payload, poslist)` | вычислить позиции сплита с нормализацией |
| `rawsend_payload_segmented(desync, part, offset, opts)` | отсылка части пакета |
| `ipfrag2(dis, opts)` | фрагментация в 2 IP-фрагмента |
| `wsize_rewrite(dis, arg)` | измена TCP window size и scale |
| `blob(desync, name)` / `blob_exist` / `blob_or_def` | доступ к блобам |
| `direction_check(desync, dir)` | проверка направления |
| `payload_check(desync, list)` | проверка типа пейлоада |
| `replay_first` / `replay_drop` / `replay_drop_set` | работа с реплеями |

## 7. Стратегии `zapret-antidpi.lua` (55 KB)

Полныый реестр с аргументами — в `05-методы-модификации-трафика.md` раздел 2.
Здесь краткий лист с аналогами v1.

| Функция | Аналог в nfqws1 | Назначение |
|---|---|---|
| `drop` | — | отбросить пакет |
| `send` | `--dup` | дублировать/отправить пакет; `delay=<msec>` — с задержкой |
| `rst` | `--dpi-desync=rst` | отдать TCP RST; `rstack` — RST,ACK |
| `pktmod` | `--orig` | модификация текущегго пакета без генерации новых |
| `fake` | `--fake` | подставить блоб вместо/к пейлоаду; `tls_mod`, `optional` |
| `multisplit` | `--split-pos` | многократная сегментация по списку позиций |
| `multidisorder` | `--dpi-desync=multidisorder` | многократный десинхронизация-порядок |
| `fakedsplit` | — | fake + сплит в одном пакете (одна позиция) |
| `fakeddisorder` | — | fake + десинхронизация порядка двух сегментов |
| `hostfakesplit` | `--dpi-desync=hostfakesplit` | сплит с привязкой к хосту и фейк-хостами |
| `tcpseg` | — | произвольная TCP-сегментация по двум позициям; `seqovl` |
| `synack` | `--dpi-desync=synack` | подменить SYN-ACK обмен |
| `synack_split` | `--synack-split` | сплит SYN/ACK; `mode=syn\|synack\|acksyn` |
| `oob` | tpws `--oob` | OOB-байт / urgent pointer; `byte`, `char`, `urp` |
| `wsize` | `--wsize` | TCP window size и scale |
| `wssize` | `--wssize` | то же + принудительный cutoff по пейлоадам |
| `wssize_fixer` | — | как `wssize` + возврат wsize после cutoff |
| `syndata` | `--dpi-desync=syndata` | подставить данные в TLS-соединение |
| `tls_client_hello_clone` | — | клонировать ClientHello с правками SNI |
| `http_domcase` | `--domcase` | регистр домена в URL |
| `http_hostcase` | `--hostcase` | написание заголовка Host; `spell=` 4 символа |
| `http_methodeol` | `--methodeol` | EOL после метода (исползовать последней) |
| `http_unixeol` | tpws `--unixeol` | все EOL в `\n` |
| `udplen` | — | изменити длину UDP пейлоада; `increment`, `min`, `max`, `pattern` |
| `dht_dn` | — | манипуляция DHT/DNS-имён |

Внутренние хелперы (не выываются как стратегии): `send_timer_delayed`,
`multidisorder_send`, `multidisorder_legacy`, `pos_normalize`, `pos_array_normalize`.

**ФИКС:** функций `split` и `disorder` в актуальном релизе **НЕТ** (раньше этот лист
их содержал ошибочно). Их роль игzает `multisplit` и `multidisorder`.

## 8. Стандартные аргументы стратегий

### Направление
`dir=in|out|any`

### Fooling
```
ip_ttl=N            ip6_ttl=N
ip_autottl=delta,min-max      ip6_autottl=delta,min-max
ip6_hopbyhop[=hex]  ip6_hopbyhop2[=hex]
ip6_destopt[=hex]   ip6_destopt2[=hex]
ip6_routing[=hex]   ip6_ah[=hex]
tcp_seq=N           tcp_ack=N        tcp_ts=N
tcp_md5[=hex]       tcp_ts_up        tcp_nop_del
tcp_flags_set=<list>   tcp_flags_unset=<list>
fool=<custom_fool_function>
```

### Реконструкция
`badsum` (сделать L4-сумму невалидной), `keepsum`

### Rawsend
`repeats=N`, `ifout=<iface>`, `fwmark=<mark>`

### Payload
`payload=<список типов>` — если отсутствует, допустимы все непустые известные пейлоады

### ip_id
`ip_id=seq|rnd|zero|none`, `ip_id_conn`

### IP-фрагментация
```
ipfrag[=func]        # дефолт ipfrag2
ipfrag_disorder      # слать фрагменты от последнего к первому
ipfrag_pos_tcp=N     # дефолт 32
ipfrag_pos_udp=N     # дефолт 8
ipfrag_pos_icmp=N    # дефолт 8
ipfrag_pos=N         # для других L4, дефолт 32
ipfrag_next=N        # next protocol во втором фрагменте IPv6
```

## 9. Прочие Lua-библиотеки

### `zapret-obfs.lua` (21 KB) — обфускация и шифрование

| Функция | Назначение |
|---|---|
| `wgobfs` | AES-GCM шифрование сообщений WireGuard (initiation/response/cookie) + падинг. Аргументы: `secret`, `padmin`, `padmax` |
| `udp2icmp` | прятание UDP в ICMP echo (аргументы `ccode`, `scode`) |
| `ippxor` | XOR по IP-полям |
| `dataxor` | XOR пейлоада по блобу-паттерну |
| `synhide` | скрытие SYN через magic (tsecr/x2/urp/opt) |

Пример вызова:
```
--in-range=a --out-range=a --lua-desync=wgobfs:secret=mycoolpassword
--lua-desync=udp2icmp:ccode=199:scode=199
--lua-desync=ippxor:ippxor=192:dataxor=0xABCD
```

### `zapret-auto.lua` (21 KB) — автоматический перебор стратегий
### `zapret-pcap.lua` (1.4 KB) — дамп пакетов в pcap
### `zapret-tests.lua` (37 KB) — тест-кейсы стратегий