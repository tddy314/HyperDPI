#ifndef TCP_REASSEMBLY_H
#define TCP_REASSEMBLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_ring.h>

#include "pattern.h"
#include "parser.h"

typedef struct TcpFlowSlot TcpFlowSlot;
#define TCP_REASM_MAX_WORKERS 4

typedef enum {
    TCP_REASM_WAIT = 0,
    TCP_REASM_READY,
    TCP_REASM_BYPASS,
    TCP_REASM_CACHED_FORWARD,
    TCP_REASM_CACHED_DROP,
    TCP_REASM_CONSUMED_DROP
} TcpReasmResult;

bool tcp_reassembly_init(unsigned int worker_count);
bool tcp_reassembly_process(struct rte_mbuf *packet, char *scan_target, size_t scan_target_size, ParsedPacket *out);
TcpReasmResult tcp_reassembly_process_ex(
    unsigned int worker_id,
    struct rte_mbuf *packet,
    char *scan_target,
    size_t scan_target_size,
    ParsedPacket *out,
    TcpFlowSlot **flow_out
);
void tcp_reassembly_apply_action(
    TcpFlowSlot *flow,
    ACTION action,
    struct rte_ring *tx_ring
);
void tcp_reassembly_free_timeout(unsigned int worker_id);
void tcp_reassembly_cleanup(void);

#endif
