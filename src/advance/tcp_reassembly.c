#include "advance/tcp_reassembly.h"

#include <stdio.h>
#include <string.h>
#include <netinet/in.h>

#include <rte_byteorder.h>
#include <rte_cycles.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>

#include "stats.h"

#define TCP_FLOW_BUCKET_COUNT 4096
#define TCP_FLOW_BUCKET_SIZE 4
#define TCP_REASM_TIMEOUT_MS 1000
#define TCP_REASM_MAX_SEGMENTS 64
#define TCP_REASM_MAX_PENDING_PKTS 128
#define TCP_REASM_MAX_STREAM_SIZE 16384

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol_id;
} TcpFlowKey;

typedef struct {
    uint32_t seq;
    uint32_t len;
    uint8_t *data;
} TcpSegment;

struct TcpFlowSlot {
    bool used;
    TcpFlowKey key;

    TcpSegment segments[TCP_REASM_MAX_SEGMENTS];
    uint16_t segment_count;

    struct rte_mbuf *pending_pkts[TCP_REASM_MAX_PENDING_PKTS];
    uint16_t pending_count;

    bool action_known;
    ACTION action;
    bool close_after_action;

    uint64_t last_seen_tsc;
};

static TcpFlowSlot flow_tbls[TCP_REASM_MAX_WORKERS][TCP_FLOW_BUCKET_COUNT][TCP_FLOW_BUCKET_SIZE];
static uint64_t tcp_reasm_timeout_cycles;
static unsigned int tcp_reasm_worker_count = 0;
static int timestamp_dynfield_offset = -1;

static inline uint64_t *packet_timestamp(struct rte_mbuf *packet) {
    return RTE_MBUF_DYNFIELD(
        packet,
        timestamp_dynfield_offset,
        uint64_t *
    );
}

static bool mbuf_read_copy(
    struct rte_mbuf *packet,
    uint32_t offset,
    uint32_t len,
    void *dst
) {
    const void *src = rte_pktmbuf_read(packet, offset, len, dst);
    if (src == NULL) {
        return false;
    }

    if (src != dst) {
        memcpy(dst, src, len);
    }

    return true;
}

static uint32_t hash_tcp_key(TcpFlowKey key) {
    uint32_t h = 2166136261u;

    h ^= key.src_ip;
    h *= 16777619u;
    h ^= key.dst_ip;
    h *= 16777619u;
    h ^= key.src_port;
    h *= 16777619u;
    h ^= key.dst_port;
    h *= 16777619u;
    h ^= key.protocol_id;
    h *= 16777619u;

    h ^= h >> 16;
    h *= 0x7feb352d;
    h ^= h >> 15;
    h *= 0x846ca68b;
    h ^= h >> 16;

    return h;
}

static bool same_tcp_key(const TcpFlowSlot *slot, TcpFlowKey key) {
    return (
        slot->key.src_ip == key.src_ip &&
        slot->key.dst_ip == key.dst_ip &&
        slot->key.src_port == key.src_port &&
        slot->key.dst_port == key.dst_port &&
        slot->key.protocol_id == key.protocol_id
    );
}

static void free_segments(TcpFlowSlot *flow) {
    for (uint16_t i = 0; i < flow->segment_count; i++) {
        if (flow->segments[i].data != NULL) {
            rte_free(flow->segments[i].data);
        }
    }

    flow->segment_count = 0;
}

static void free_pending_pkts(TcpFlowSlot *flow) {
    for (uint16_t i = 0; i < flow->pending_count; i++) {
        if (flow->pending_pkts[i] != NULL) {
            rte_pktmbuf_free(flow->pending_pkts[i]);
        }
    }

    flow->pending_count = 0;
}

static void reset_flow(TcpFlowSlot *flow) {
    if (flow == NULL) {
        return;
    }

    free_segments(flow);
    free_pending_pkts(flow);
    memset(flow, 0, sizeof(*flow));
}

static void init_flow(TcpFlowSlot *flow, TcpFlowKey key, uint64_t now) {
    memset(flow, 0, sizeof(*flow));
    flow->used = true;
    flow->key = key;
    flow->last_seen_tsc = now;
}

static TcpFlowSlot *find_or_create_flow(
    TcpFlowSlot flow_tbl[TCP_FLOW_BUCKET_COUNT][TCP_FLOW_BUCKET_SIZE],
    TcpFlowKey key,
    uint64_t now
) {
    uint32_t bucket_id = hash_tcp_key(key) % TCP_FLOW_BUCKET_COUNT;
    TcpFlowSlot *free_slot = NULL;

    for (uint32_t i = 0; i < TCP_FLOW_BUCKET_SIZE; i++) {
        TcpFlowSlot *slot = &flow_tbl[bucket_id][i];

        if (slot->used) {
            if (same_tcp_key(slot, key)) {
                slot->last_seen_tsc = now;
                return slot;
            }
        } else if (free_slot == NULL) {
            free_slot = slot;
        }
    }

    if (free_slot == NULL) {
        return NULL;
    }

    init_flow(free_slot, key, now);
    return free_slot;
}

static TcpFlowSlot *find_existing_flow(
    TcpFlowSlot flow_tbl[TCP_FLOW_BUCKET_COUNT][TCP_FLOW_BUCKET_SIZE],
    TcpFlowKey key,
    uint64_t now
) {
    uint32_t bucket_id = hash_tcp_key(key) % TCP_FLOW_BUCKET_COUNT;

    for (uint32_t i = 0; i < TCP_FLOW_BUCKET_SIZE; i++) {
        TcpFlowSlot *slot = &flow_tbl[bucket_id][i];

        if (slot->used && same_tcp_key(slot, key)) {
            slot->last_seen_tsc = now;
            return slot;
        }
    }

    return NULL;
}

static bool add_pending_packet(TcpFlowSlot *flow, struct rte_mbuf *packet) {
    if (flow->pending_count >= TCP_REASM_MAX_PENDING_PKTS) {
        return false;
    }

    flow->pending_pkts[flow->pending_count++] = packet;
    return true;
}

static bool add_segment_from_packet(
    TcpFlowSlot *flow,
    uint32_t seq,
    struct rte_mbuf *packet,
    uint32_t payload_offset,
    uint32_t len
) {
    if (len == 0) {
        return true;
    }

    uint32_t new_start = seq;
    uint32_t new_end = seq + len;

    for (uint16_t i = 0; i < flow->segment_count; i++) {
        TcpSegment *seg = &flow->segments[i];
        uint32_t seg_start = seg->seq;
        uint32_t seg_end = seg->seq + seg->len;

        if (new_start >= seg_start && new_end <= seg_end) {
            return true;
        }
    }

    if (flow->segment_count >= TCP_REASM_MAX_SEGMENTS) {
        return false;
    }

    uint16_t pos = 0;
    while (pos < flow->segment_count && flow->segments[pos].seq < seq) {
        pos++;
    }

    for (uint16_t i = flow->segment_count; i > pos; i--) {
        flow->segments[i] = flow->segments[i - 1];
    }

    uint8_t *copy = rte_malloc(NULL, len, 0);
    if (copy == NULL) {
        return false;
    }

    if (!mbuf_read_copy(packet, payload_offset, len, copy)) {
        rte_free(copy);
        return false;
    }

    flow->segments[pos].seq = seq;
    flow->segments[pos].len = len;
    flow->segments[pos].data = copy;
    flow->segment_count++;

    return true;
}

static uint32_t get_first_seq(const TcpFlowSlot *flow) {
    uint32_t first = flow->segments[0].seq;

    for (uint16_t i = 1; i < flow->segment_count; i++) {
        if (flow->segments[i].seq < first) {
            first = flow->segments[i].seq;
        }
    }

    return first;
}

static uint32_t build_contiguous_stream(
    const TcpFlowSlot *flow,
    uint8_t *stream,
    uint32_t stream_size
) {
    if (flow->segment_count == 0) {
        return 0;
    }

    uint32_t expected = get_first_seq(flow);
    uint32_t written = 0;

    for (uint16_t i = 0; i < flow->segment_count; i++) {
        const TcpSegment *seg = &flow->segments[i];
        uint32_t seg_start = seg->seq;
        uint32_t seg_end = seg->seq + seg->len;

        if (seg_end <= expected) {
            continue;
        }

        if (seg_start > expected) {
            break;
        }

        uint32_t skip = expected - seg_start;
        uint32_t copy_len = seg->len - skip;

        if (written + copy_len > stream_size) {
            copy_len = stream_size - written;
        }

        memcpy(stream + written, seg->data + skip, copy_len);
        written += copy_len;
        expected += copy_len;

        if (written == stream_size) {
            break;
        }
    }

    return written;
}

static bool parse_headers(
    struct rte_mbuf *packet,
    struct rte_ipv4_hdr *ip_hdr,
    struct rte_tcp_hdr *tcp_hdr,
    uint16_t *ip_hdr_len,
    uint16_t *tcp_hdr_len,
    uint16_t *ip_total_len
) {
    struct rte_ether_hdr eth_hdr;
    uint32_t ip_offset = sizeof(struct rte_ether_hdr);

    if (!mbuf_read_copy(packet, 0, sizeof(eth_hdr), &eth_hdr)) {
        return false;
    }

    if (rte_be_to_cpu_16(eth_hdr.ether_type) != RTE_ETHER_TYPE_IPV4) {
        return false;
    }

    if (!mbuf_read_copy(packet, ip_offset, sizeof(*ip_hdr), ip_hdr)) {
        return false;
    }

    uint8_t version = ip_hdr->version_ihl >> 4;
    uint8_t ihl = ip_hdr->version_ihl & 0x0f;

    if (version != 4 || ihl < 5) {
        return false;
    }

    *ip_hdr_len = ihl * 4;
    if (*ip_hdr_len > 60) {
        return false;
    }

    if (ip_hdr->next_proto_id != IPPROTO_TCP) {
        return false;
    }

    *ip_total_len = rte_be_to_cpu_16(ip_hdr->total_length);
    if (*ip_total_len < *ip_hdr_len + sizeof(*tcp_hdr)) {
        return false;
    }

    uint32_t tcp_offset = ip_offset + *ip_hdr_len;
    if (!mbuf_read_copy(packet, tcp_offset, sizeof(*tcp_hdr), tcp_hdr)) {
        return false;
    }

    *tcp_hdr_len = ((tcp_hdr->data_off >> 4) & 0x0f) * 4;
    if (*tcp_hdr_len < sizeof(*tcp_hdr)) {
        return false;
    }

    if (*ip_total_len < *ip_hdr_len + *tcp_hdr_len) {
        return false;
    }

    return true;
}

static bool parse_stream_target(
    const uint8_t *stream,
    uint32_t stream_len,
    uint16_t dst_port,
    char *scan_target,
    size_t scan_target_size,
    ParsedPacket *out
) {
    if (dst_port == 80) {
        if (!parse_http(stream, (uint16_t)stream_len, scan_target, scan_target_size)) {
            return false;
        }

        out->type = PARSE_HTTP;
    } else if (dst_port == 443) {
        if (!parse_tls_sni(stream, (uint16_t)stream_len, scan_target, scan_target_size)) {
            return false;
        }

        out->type = PARSE_HTTPS;
    } else {
        return false;
    }

    out->payload = NULL;
    out->payload_len = (uint16_t)stream_len;
    out->dst_port = dst_port;
    return true;
}

bool tcp_reassembly_init(unsigned int worker_count) {
    if(worker_count == 0 || worker_count > TCP_REASM_MAX_WORKERS) {
        return false;
    }

    tcp_reasm_worker_count = worker_count;
    memset(flow_tbls, 0, sizeof(flow_tbls));
    tcp_reasm_timeout_cycles = rte_get_tsc_hz() * TCP_REASM_TIMEOUT_MS / 1000;
    timestamp_dynfield_offset = rte_mbuf_dynfield_lookup(
        "hyperdpi_timestamp",
        NULL
    );
    return true;
}

bool tcp_reassembly_process(
    struct rte_mbuf *packet,
    char *scan_target,
    size_t scan_target_size,
    ParsedPacket *out
) {
    return parser_packet(packet, out, scan_target, scan_target_size);
}

TcpReasmResult tcp_reassembly_process_ex(
    unsigned int worker_id,
    struct rte_mbuf *packet,
    char *scan_target,
    size_t scan_target_size,
    ParsedPacket *out,
    TcpFlowSlot **flow_out
) {
    struct rte_ipv4_hdr ip_hdr;
    struct rte_tcp_hdr tcp_hdr;
    uint16_t ip_hdr_len;
    uint16_t tcp_hdr_len;
    uint16_t ip_total_len;

    if (flow_out != NULL) {
        *flow_out = NULL;
    }

    if (worker_id >= tcp_reasm_worker_count ||
        packet == NULL || scan_target == NULL || out == NULL) {
        // printf("TCP REASM: invalid args\n");
        return TCP_REASM_CONSUMED_DROP;
    }

    TcpFlowSlot (*flow_tbl)[TCP_FLOW_BUCKET_SIZE] = flow_tbls[worker_id];

    if (!parse_headers(packet, &ip_hdr, &tcp_hdr, &ip_hdr_len, &tcp_hdr_len, &ip_total_len)) {
        // printf("TCP REASM: parse_headers fail\n");
        if (parser_packet(packet, out, scan_target, scan_target_size)) {
            return TCP_REASM_BYPASS;
        }

        out->type = PARSE_NON_DPI;
        return TCP_REASM_BYPASS;
    }

    uint16_t src_port = rte_be_to_cpu_16(tcp_hdr.src_port);
    uint16_t dst_port = rte_be_to_cpu_16(tcp_hdr.dst_port);
    uint32_t payload_offset = sizeof(struct rte_ether_hdr) + ip_hdr_len + tcp_hdr_len;
    uint32_t payload_len = ip_total_len - ip_hdr_len - tcp_hdr_len;
    bool close_flow = (tcp_hdr.tcp_flags & (0x01 | 0x04)) != 0;

    if (dst_port != 80 && dst_port != 443) {
        // printf("TCP REASM: skip port %u\n", dst_port);
        if (parser_packet(packet, out, scan_target, scan_target_size)) {
            return TCP_REASM_BYPASS;
        }

        out->type = PARSE_NON_DPI;
        return TCP_REASM_BYPASS;
    }

    TcpFlowKey key = {
        .src_ip = ip_hdr.src_addr,
        .dst_ip = ip_hdr.dst_addr,
        .src_port = src_port,
        .dst_port = dst_port,
        .protocol_id = ip_hdr.next_proto_id
    };

    uint64_t now = rte_rdtsc();

    if (payload_len == 0) {
        // printf("TCP REASM: zero payload\n");
        TcpFlowSlot *flow = find_existing_flow(flow_tbl, key, now);

        if (flow != NULL && flow->action_known) {
            TcpReasmResult result =
                flow->action == DROP ? TCP_REASM_CACHED_DROP : TCP_REASM_CACHED_FORWARD;

            if (close_flow) {
                reset_flow(flow);
            }

            return result;
        }

        if (close_flow && flow != NULL) {
            reset_flow(flow);
        }

        out->type = PARSE_NON_DPI;
        return TCP_REASM_BYPASS;
    }

    TcpFlowSlot *flow = find_or_create_flow(flow_tbl, key, now);
    if (flow == NULL) {
        // printf("TCP REASM: no flow slot\n");
        rte_pktmbuf_free(packet);
        return TCP_REASM_CONSUMED_DROP;
    }

    if (flow->action_known) {
        TcpReasmResult result =
            flow->action == DROP ? TCP_REASM_CACHED_DROP : TCP_REASM_CACHED_FORWARD;

        if (close_flow) {
            reset_flow(flow);
        }

        return result;
    }

    if (!add_pending_packet(flow, packet)) {
        // printf("TCP REASM: pending full\n");
        reset_flow(flow);
        return TCP_REASM_CONSUMED_DROP;
    }

    uint32_t seq = rte_be_to_cpu_32(tcp_hdr.sent_seq);
    if (!add_segment_from_packet(
        flow,
        seq,
        packet,
        payload_offset,
        payload_len
    )) {
        // printf("TCP REASM: add segment fail\n");
        reset_flow(flow);
        return TCP_REASM_CONSUMED_DROP;
    }

    uint8_t stream[TCP_REASM_MAX_STREAM_SIZE];
    uint32_t stream_len = build_contiguous_stream(flow, stream, sizeof(stream));

    if (!parse_stream_target(
        stream,
        stream_len,
        dst_port,
        scan_target,
        scan_target_size,
        out
    )) {
        // printf("TCP REASM: wait stream_len=%u dst_port=%u segments=%u\n",
        //     stream_len,
        //     dst_port,
        //     flow->segment_count
        // );
        if (close_flow) {
            reset_flow(flow);
            return TCP_REASM_CONSUMED_DROP;
        }

        return TCP_REASM_WAIT;
    }

    // printf("TCP REASM: ready target=%s\n", scan_target);

    if (flow_out != NULL) {
        *flow_out = flow;
    }

    flow->close_after_action = close_flow;

    return TCP_REASM_READY;
}

void tcp_reassembly_apply_action(
    TcpFlowSlot *flow,
    ACTION action,
    struct rte_ring *tx_ring
) {
    if (flow == NULL) {
        return;
    }

    unsigned int core_id = rte_lcore_id();

    for (uint16_t i = 0; i < flow->pending_count; i++) {
        struct rte_mbuf *packet = flow->pending_pkts[i];

        if (packet == NULL) {
            continue;
        }

        stats_processed_add(
            core_id,
            1,
            rte_pktmbuf_pkt_len(packet)
        );

        if(timestamp_dynfield_offset >= 0) {
            stats_latency_add(
                core_id,
                rte_rdtsc() - *packet_timestamp(packet)
            );
        }

        if (action == DROP) {
            stats_drop_add(core_id, 1);
            rte_pktmbuf_free(packet);
        } else {
            if (tx_ring == NULL || rte_ring_enqueue(tx_ring, packet) < 0) {
                stats_ring_drop_add(core_id, 1);
                stats_drop_add(core_id, 1);
                rte_pktmbuf_free(packet);
            }
        }
    }

    flow->pending_count = 0;
    free_segments(flow);

    if (flow->close_after_action) {
        reset_flow(flow);
        return;
    }

    flow->action_known = true;
    flow->action = action;
}

void tcp_reassembly_free_timeout(unsigned int worker_id) {
    if(worker_id >= tcp_reasm_worker_count) {
        return;
    }

    uint64_t now = rte_rdtsc();
    TcpFlowSlot (*flow_tbl)[TCP_FLOW_BUCKET_SIZE] = flow_tbls[worker_id];

    for (uint32_t bucket = 0; bucket < TCP_FLOW_BUCKET_COUNT; bucket++) {
        for (uint32_t i = 0; i < TCP_FLOW_BUCKET_SIZE; i++) {
            TcpFlowSlot *flow = &flow_tbl[bucket][i];

            if (!flow->used) {
                continue;
            }

            if (now - flow->last_seen_tsc > tcp_reasm_timeout_cycles) {
                reset_flow(flow);
            }
        }
    }
}

void tcp_reassembly_cleanup(void) {
    for(unsigned int worker_id = 0; worker_id < tcp_reasm_worker_count; worker_id++) {
        TcpFlowSlot (*flow_tbl)[TCP_FLOW_BUCKET_SIZE] = flow_tbls[worker_id];

        for (uint32_t bucket = 0; bucket < TCP_FLOW_BUCKET_COUNT; bucket++) {
            for (uint32_t i = 0; i < TCP_FLOW_BUCKET_SIZE; i++) {
                TcpFlowSlot *flow = &flow_tbl[bucket][i];

                if (flow->used) {
                    reset_flow(flow);
                }
            }
        }
    }
}
