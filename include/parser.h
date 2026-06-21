#ifndef PARSER_H
#define PARSER_H
#include<rte_mbuf.h>

typedef enum {
    PARSE_NON_DPI,
    PARSE_HTTP,
    PARSE_HTTPS
} ParseType;

typedef struct {
    ParseType type;
    const uint8_t *payload;
    uint16_t payload_len;
    uint16_t dst_port;
} ParsedPacket;

bool parser_packet(struct rte_mbuf *packet, ParsedPacket *out, char* scan_target, size_t scan_target_size);

bool parse_http(
    const uint8_t *payload,
    uint16_t payload_len,
    char *scan_target,
    size_t scan_target_size
);

bool parse_tls_sni(
    const uint8_t *payload,
    uint16_t payload_len,
    char *scan_target,
    size_t scan_target_size
);

#endif