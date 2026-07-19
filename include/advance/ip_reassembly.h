
#ifndef IP_REASSEMBLY_H
#define IP_REASSEMBLY_H
#include<stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <rte_ether.h>
#include<rte_mbuf_core.h>
#include <rte_mempool.h>
#define MAX_BIT_RANGE 128
#define MAX_IP_HDR_LEN 60
#define IP_REASM_MAX_WORKERS 4

typedef enum {
    IP_REASM_MODE_LINEARIZE,
    IP_REASM_MODE_FRAG_TABLE
} IpReassemblyMode;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t protocol_id;
    uint16_t id;
} IpKey;

typedef struct {
    bool used;
    IpKey key;

    struct rte_ether_hdr eth_hdr;
    uint8_t ip_hdr_raw[MAX_IP_HDR_LEN];
    uint16_t ip_hdr_len;

    uint8_t *payload_buf;
    uint32_t payload_capacity;

    bool has_last_fragment;
    uint32_t total_payload_len;

    uint64_t bit_range[MAX_BIT_RANGE];

    uint64_t last_seen_tsc;
    uint64_t timestamp_tsc;
    
} IpFragmentSlot;



bool ip_reassembly_init(
    struct rte_mempool *mbuf_pool,
    IpReassemblyMode mode,
    unsigned int worker_count
);
struct rte_mbuf *ip_reassembly_process(unsigned int worker_id, struct rte_mbuf *packet);
void ip_reassembly_free_timeout(unsigned int worker_id);
void ip_reassembly_cleanup(void);


#endif
