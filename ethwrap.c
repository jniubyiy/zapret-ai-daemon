#include <stdio.h>
#include <string.h>
#include "darkmagic.h"
#include "protocol.h"

void zapret_dissect_eth(const uint8_t *data, size_t len, struct dissect *dis, bool no_payload_check)
{
    if (len >= 14) {
        proto_dissect_l3l4(data + 14, len - 14, dis, no_payload_check);
    } else {
        memset(dis, 0, sizeof(*dis));
    }
}

int zapret_extract_host(const uint8_t *payload, size_t len, char *out, size_t out_cap)
{
    if (!payload || !len) return 0;
    // Отладочный fprintf(stderr, "EXTRACT: ...") убран: он печатался в тот же
    // лог демона и несл полезной инфы. Статический счётчик dbg тоже убран —
    // он был немьютекс-состоянием при ДВУХ конкурентных снифферах.
    if (IsTLSClientHello(payload, len, true)) {
        if (TLSHelloExtractHost(payload, len, out, out_cap, true)) return (int)strlen(out);
    }
    if (IsHttp(payload, len)) {
        if (HttpExtractHost(payload, len, out, out_cap)) return (int)strlen(out);
    }
    return 0;
}