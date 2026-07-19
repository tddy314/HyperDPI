#define NUM_BUFS 131071
#define MBUF_CACHE_SZ 256
#define RX_RING_SZ 1024
#define TX_RING_SZ 65536
#define MAX_WORKERS 4
#define WORKER_RING_SZ 65536
#define TX_QUEUE_SZ 1024
#define SCAN_TARGET_SZ 2048
#define RX_RATE_LIMIT_BPS 1000000000ULL
#define ADVANCED_RX_RATE_LIMIT_BPS 700000000ULL
#define REASSEMBLY_NUM_BUFS 65535
#define MBUF_CACHE_SIZE 256
#define REASSEMBLY_CLEANUP_INTERVAL_MS 100ULL

#include<stdio.h>
#include<string.h>
#include<stdlib.h>
#include<limits.h>
#include<rte_eal.h>
#include<rte_ethdev.h>
#include<rte_mempool.h>
#include<rte_mbuf.h>
#include<rte_mbuf_dyn.h>
#include<rte_ring.h>
#include<rte_lcore.h>
#include<rte_launch.h>
#include<rte_cycles.h>
#include<rte_pause.h>
#include<stdbool.h>
#include<stdatomic.h>
#include<hs/hs.h>
#include <netinet/in.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>

#include "pattern.h"
#include "main.h"
#include "dpi_engine.h"
#include "parser.h"
#include "stats.h"
#include "advance/ip_reassembly.h"
#include "advance/tcp_reassembly.h"

typedef struct {
    int worker_id;
    struct rte_ring *packet_queue;
    struct rte_ring *tx_queue;
    hs_scratch_t *scratch;
} WorkerArg; 

Pattern patterns[MAX_PATTERN_SIZE];
WorkerArg worker_args[MAX_WORKERS];

struct rte_ring *worker_rings[MAX_WORKERS];
struct rte_ring *tx_ring;

static struct rte_mempool *packet_pool = NULL;
static int timestamp_dynfield_offset = -1;

static const struct rte_mbuf_dynfield timestamp_dynfield_desc = {
    .name = "hyperdpi_timestamp",
    .size = sizeof(uint64_t),
    .align = __alignof__(uint64_t),
};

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
    if(src == NULL) {
        return false;
    }

    if(src != dst) {
        memcpy(dst, src, len);
    }

    return true;
}

char read_file_buff[MAX_PATTERN_LINE];
int pattern_sz; 

static int current_worker = 0;
static unsigned int worker_count = MAX_WORKERS;
static _Atomic unsigned int workers_ready = 0;
static bool match_log_enabled = false;

static bool parse_print_mode(int argc, char **argv) {
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--show-match") == 0 ||
           strcmp(argv[i], "--log-match") == 0) {
            match_log_enabled = true;
            stats_set_print_enabled(true);
            continue;
        }

        if(strcmp(argv[i], "--print-mode") != 0) continue;

        if(i + 1 >= argc) return false;

        if(strcmp(argv[i + 1], "performance") == 0) {
            match_log_enabled = false;
            stats_set_print_enabled(true);
        } else if(strcmp(argv[i + 1], "match") == 0) {
            match_log_enabled = true;
            stats_set_print_enabled(false);
        } else if(strcmp(argv[i + 1], "both") == 0) {
            match_log_enabled = true;
            stats_set_print_enabled(true);
        } else if(strcmp(argv[i + 1], "none") == 0) {
            match_log_enabled = false;
            stats_set_print_enabled(false);
        } else {
            return false;
        }
    }

    return true;
}

static bool is_advanced_mode(int argc, char **argv) {
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--advanced") == 0 ||
           strcmp(argv[i], "--advance") == 0) {
            return true;
        }
    }

    return false;
}

static IpReassemblyMode parse_ip_reassembly_mode(int argc, char **argv) {
    for(int i = 1; i + 1 < argc; i++) {
        if(strcmp(argv[i], "--ip-reasm") != 0) continue;

        if(strcmp(argv[i + 1], "custom") == 0 ||
           strcmp(argv[i + 1], "frag-table") == 0) {
            return IP_REASM_MODE_FRAG_TABLE;
        }

        return IP_REASM_MODE_LINEARIZE;
    }

    return IP_REASM_MODE_LINEARIZE;
}


static void trim_newline(char *s) {
    size_t len = strlen(s);

    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[len - 1] = '\0';
        len--;
    }
}

void allocate_to_workers(struct rte_mbuf **packets, int packets_cnt) {
    unsigned int enqueued = rte_ring_enqueue_burst(
        worker_rings[current_worker],
        (void **)packets,
        (unsigned int)packets_cnt,
        NULL
    );

    if(enqueued < (unsigned int)packets_cnt) {
        stats_ring_drop_add(
            rte_lcore_id(),
            (unsigned int)packets_cnt - enqueued
        );
        stats_drop_add(
            rte_lcore_id(),
            (unsigned int)packets_cnt - enqueued
        );

        for(unsigned int i = enqueued; i < (unsigned int)packets_cnt; i++) {
            rte_pktmbuf_free(packets[i]);
        }
    }

    current_worker = (current_worker + 1) % worker_count;
}

bool parse_worker_count(int argc, char **argv) {
    for(int i = 1; i < argc; i++) {
        if(strcmp(argv[i], "--workers") != 0) continue;

        if(i + 1 >= argc) return false;

        char *end = NULL;
        unsigned long value = strtoul(argv[i + 1], &end, 10);
        if(*argv[i + 1] == '\0' || *end != '\0' ||
           value < 2 || value > MAX_WORKERS) {
            return false;
        }

        worker_count = (unsigned int)value;
        return true;
    }

    return true;
}

int rx_thread(void *arg) {
    struct rte_mbuf *packets_rv[32];
    uint64_t next_burst_tsc = rte_rdtsc();
    uint64_t tsc_hz = rte_get_tsc_hz();

    while(1) {
        uint16_t packets_rv_cnt = rte_eth_rx_burst(0, 0, packets_rv, 32);
        if(packets_rv_cnt == 0) continue;

        uint64_t bytes_rv = 0;
        for(uint16_t i = 0; i < packets_rv_cnt; i++) {
            *packet_timestamp(packets_rv[i]) = rte_rdtsc();
            bytes_rv += rte_pktmbuf_pkt_len(packets_rv[i]);
        }

        stats_rx_add(rte_lcore_id(), packets_rv_cnt, bytes_rv);
        allocate_to_workers(packets_rv, packets_rv_cnt);

        uint64_t burst_cycles =
            bytes_rv * 8ULL * tsc_hz / RX_RATE_LIMIT_BPS;
        uint64_t now = rte_rdtsc();

        if(next_burst_tsc < now) {
            next_burst_tsc = now;
        }

        next_burst_tsc += burst_cycles;
        while(rte_rdtsc() < next_burst_tsc) {
            rte_pause();
        }
    }

    return 0;
}

int worker_thread(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    struct rte_mbuf *packets[32];
    struct rte_mbuf *forward_packets[32];
    unsigned int core_id = rte_lcore_id();

    atomic_fetch_add_explicit(
        &workers_ready,
        1,
        memory_order_release
    );
    
    while(1) {
        unsigned int packets_cnt = rte_ring_dequeue_burst(
            w->packet_queue,
            (void **)packets,
            32,
            NULL
        );

        if(packets_cnt == 0) continue;

        unsigned int forward_cnt = 0;

        for(int i = 0; i < packets_cnt; i++) {
            ParsedPacket parsed;
            char scan_target[SCAN_TARGET_SZ];
            uint32_t packet_len = rte_pktmbuf_pkt_len(packets[i]);

            bool parsed_ok = parser_packet(
                packets[i],
                &parsed,
                scan_target,
                sizeof(scan_target)
            );

            if(!parsed_ok) {
                stats_latency_add(
                    core_id,
                    rte_rdtsc() - *packet_timestamp(packets[i])
                );
                stats_processed_add(core_id, 1, packet_len);
                stats_non_dpi_add(core_id, 1);
                stats_drop_add(core_id, 1);
                rte_pktmbuf_free(packets[i]);
                continue;
            }

            if(parsed.type == PARSE_HTTP) {
                stats_http_add(core_id, 1);
            } else if(parsed.type == PARSE_HTTPS) {
                stats_https_add(core_id, 1);
            }

            TRAFFIC traffic_type =
                parsed.type == PARSE_HTTP ? HTTP : HTTPS;
            DpiScanResult scan_result;

            bool scan_ok = dpi_engine_scan(
                traffic_type,
                scan_target,
                strlen(scan_target),
                w->scratch,
                &scan_result
            );

            stats_processed_add(core_id, 1, packet_len);
            stats_latency_add(
                core_id,
                rte_rdtsc() - *packet_timestamp(packets[i])
            );

            if(match_log_enabled) {
                if(scan_ok && scan_result.matched) {
                    printf(
                        "MATCH target=%s rule_id=%u action=%s\n",
                        scan_target,
                        scan_result.rule_id,
                        scan_result.action == DROP ? "DROP" : "FORWARD"
                    );
                } else if(scan_ok) {
                    printf("NO MATCH target=%s action=FORWARD\n", scan_target);
                }
            }


            if(!scan_ok || scan_result.action == DROP) {
                stats_drop_add(core_id, 1);
                rte_pktmbuf_free(packets[i]);
                continue;
            }

    
            forward_packets[forward_cnt++] = packets[i];
        }

        if(forward_cnt > 0) {
            unsigned int enqueued = rte_ring_enqueue_burst(
                w->tx_queue,
                (void **)forward_packets,
                forward_cnt,
                NULL
            );

            if(enqueued < forward_cnt) {
                unsigned int dropped = forward_cnt - enqueued;
                stats_ring_drop_add(core_id, dropped);
                stats_drop_add(core_id, dropped);

                for(unsigned int i = enqueued; i < forward_cnt; i++) {
                    rte_pktmbuf_free(forward_packets[i]);
                }
            }
        }
    }

    return 0;
}

int tx_thread(void *arg) {
    struct rte_mbuf *packets[32];
    unsigned int buffer_cnt = 0;
    uint64_t first_packet_tsc = 0;
    uint64_t flush_cycles = rte_get_tsc_hz() / 1000;

    while(1) {
        unsigned int  remainning = 32 - buffer_cnt;
        unsigned int packet_cnt_rv = rte_ring_dequeue_burst(
            tx_ring,
            (void **)&packets[buffer_cnt],
            remainning,
            NULL
        );

        if(buffer_cnt == 0 && packet_cnt_rv > 0) {
            first_packet_tsc = rte_rdtsc();
        }

        buffer_cnt += packet_cnt_rv;

        bool timeout = buffer_cnt > 0 &&
            rte_rdtsc() - first_packet_tsc >= flush_cycles;

        if(buffer_cnt < 32 && !timeout) continue;

        uint16_t sent = rte_eth_tx_burst(
            0,                 // port id
            0,                 // queue id
            packets,
            (uint16_t)buffer_cnt
        );

        stats_forward_add(rte_lcore_id(), sent);
        stats_drop_add(rte_lcore_id(), buffer_cnt - sent);

        for (uint16_t i = sent; i < buffer_cnt; i++) {
            rte_pktmbuf_free(packets[i]);
        }

        buffer_cnt = 0;
    }
    return 0;
}



void read_pattern() {
    FILE *f = fopen("configs/patterns.txt", "r");

    while(fgets(read_file_buff, sizeof(read_file_buff), f)) {
        char *traffic;
        char *regex;
        char *action;
        char *priority;
        char *filter_name;
        char *filter_group;
        char *comma1;
        char *comma2;
        char *comma3;
        char *comma4;
        char *comma5;

        trim_newline(read_file_buff);

        if (pattern_sz >= MAX_PATTERN_SIZE) {
            break;
        }

        traffic = read_file_buff;

        comma1 = strchr(read_file_buff, ',');

        if (comma1 == NULL) {
            continue;
        }

        *comma1 = '\0';

        regex = comma1 + 1;

        comma2 = strchr(regex, ',');

        if (comma2 == NULL) {
            continue;
        }
        *comma2 = '\0';

        action = comma2 + 1;
        comma3 = strchr(action, ',');
        priority = NULL;
        if(comma3 != NULL) {
            *comma3 = '\0';
            priority = comma3 + 1;
        }

        filter_name = NULL;
        filter_group = NULL;
        if(priority != NULL) {
            comma4 = strchr(priority, ',');
            if(comma4 != NULL) {
                *comma4 = '\0';
                filter_name = comma4 + 1;

                comma5 = strchr(filter_name, ',');
                if(comma5 != NULL) {
                    *comma5 = '\0';
                    filter_group = comma5 + 1;
                }
            }
        }

        if (strcmp(traffic, "HTTP") == 0) {
            patterns[pattern_sz].traffic_type = HTTP;
        } else if (strcmp(traffic, "HTTPS") == 0) {
            patterns[pattern_sz].traffic_type = HTTPS;
        } else {
            continue;
        }

        patterns[pattern_sz].priority = UINT_MAX;
        if(priority != NULL && *priority != '\0') {
            char *priority_end = NULL;
            unsigned long parsed_priority = strtoul(
                priority,
                &priority_end,
                10
            );

            if(*priority_end != '\0' || parsed_priority > UINT_MAX) {
                continue;
            }

            patterns[pattern_sz].priority =
                (unsigned int)parsed_priority;
        }

        strncpy(patterns[pattern_sz].regex, regex, MAX_REGEX_SIZE - 1);
        patterns[pattern_sz].regex[MAX_REGEX_SIZE - 1] = '\0';

        patterns[pattern_sz].filter_name[0] = '\0';
        patterns[pattern_sz].filter_group[0] = '\0';

        if(filter_name != NULL) {
            strncpy(
                patterns[pattern_sz].filter_name,
                filter_name,
                MAX_FILTER_NAME_SIZE - 1
            );
            patterns[pattern_sz].filter_name[MAX_FILTER_NAME_SIZE - 1] = '\0';
        }

        if(filter_group != NULL) {
            strncpy(
                patterns[pattern_sz].filter_group,
                filter_group,
                MAX_FILTER_GROUP_SIZE - 1
            );
            patterns[pattern_sz].filter_group[MAX_FILTER_GROUP_SIZE - 1] = '\0';
        }

        if (strcmp(action, "DROP") == 0) {
            patterns[pattern_sz].action = DROP;
        } else if (strcmp(action, "FORWARD") == 0) {
            patterns[pattern_sz].action = FORWARD;
        } else {
            continue;
        }
        
        // printf("traffic=%s regex=%s action=%s\n",
        // patterns[pattern_sz].traffic_type == HTTP ? "HTTP" : "HTTPS",
        // patterns[pattern_sz].regex,
        // patterns[pattern_sz].action == DROP ? "DROP" : "FORWARD");

        pattern_sz++;
    }

    fclose(f);
}

bool check_lcore_count() {
    unsigned int cores_need = 1 + worker_count + 1 + 1;
    unsigned int avaiable_cores = rte_lcore_count() - 1;

    return (avaiable_cores >= cores_need);
}

int init_dpdk_port(uint16_t port_id){ // khởi tạo port để đọc traffic
    struct rte_eth_conf port_conf = {0};

    int cnt = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
    if(cnt < 0) {
        return cnt;
    }

    cnt = rte_eth_rx_queue_setup(
        port_id,
        0,
        RX_RING_SZ,
        rte_eth_dev_socket_id(port_id),
        NULL,
        packet_pool
    );

    if(cnt < 0) return cnt;

    cnt = rte_eth_tx_queue_setup(
        port_id,
        0,
        TX_QUEUE_SZ,
        rte_eth_dev_socket_id(port_id),
        NULL
    );

    if(cnt < 0) return cnt;

    cnt = rte_eth_dev_start(port_id);

    if(cnt < 0) return cnt;

    return 0;
}

bool init_worker_rings() {
    for(unsigned int i = 0; i < worker_count; i++) {
        char ring_name[30];
        snprintf(ring_name, sizeof(ring_name), "worker %u", i);
        worker_rings[i] = rte_ring_create(
            ring_name,
            WORKER_RING_SZ,
            rte_socket_id(),
            RING_F_SC_DEQ
        );

        if(worker_rings[i] == NULL) return false;
    }

    return true;
}

bool init_tx_ring() {
    tx_ring = rte_ring_create(
        "worker_to_tx_ring",
        TX_RING_SZ,
        rte_socket_id(),
        RING_F_SC_DEQ
    );

    return (tx_ring != NULL);
}

bool init_database() {
    pattern_sz = 0;
    read_pattern();

    if(!dpi_engine_init(patterns, pattern_sz)) {
        return false;
    }

    return true;
}

bool init_dpdk(int argc, char **argv) {
    int ret = rte_eal_init(argc, argv);

    if (ret < 0) {
        return false;
    }

    timestamp_dynfield_offset = rte_mbuf_dynfield_register(
        &timestamp_dynfield_desc
    );
    if(timestamp_dynfield_offset < 0) {
        printf("Cannot register mbuf timestamp dynamic field\n");
        return false;
    }

    packet_pool = rte_pktmbuf_pool_create(
        "PACKET_POOL",
        NUM_BUFS,
        MBUF_CACHE_SZ,
        0,
        RTE_MBUF_DEFAULT_BUF_SIZE,
        rte_socket_id()
    );

    if (packet_pool == NULL) {
        return false;
    }

    if(init_dpdk_port(0) < 0) {
        return false;
    }

    if(!init_worker_rings() || !init_tx_ring()) {
        return false;
    }

    return true;
}

bool init_threads() {
    if(!check_lcore_count()) return false;

    unsigned int lcore_id = rte_lcore_id();
    int res;

    // Launch Workers .
    for(unsigned int i = 0; i < worker_count; i++) {
        worker_args[i].worker_id = i;
        worker_args[i].packet_queue = worker_rings[i];
        worker_args[i].tx_queue = tx_ring;

        if(!dpi_engine_clone_scratch(&worker_args[i].scratch)) {
            return false;
        }

        lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
        res = rte_eal_remote_launch(
            worker_thread,
            &worker_args[i],
            lcore_id
        );
        if(res < 0) return false;
    }

    // Launch TX.
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(tx_thread, NULL, lcore_id);
    if(res < 0) return false;

    // Launch Stats.
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(stats_thread, NULL, lcore_id);
    if(res < 0) return false;

    while(atomic_load_explicit(
        &workers_ready,
        memory_order_acquire
    ) < worker_count) {
        rte_pause();
    }

    // Launch RX .
    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(rx_thread, NULL, lcore_id);

    return res == 0;
}


/// ADVANCE SCOPE

static struct rte_mempool *reassembly_pool = NULL;

static uint32_t fnv1a_u32(uint32_t hash, uint32_t value) {
    hash ^= value & 0xff;
    hash *= 16777619u;

    hash ^= (value >> 8) & 0xff;
    hash *= 16777619u;

    hash ^= (value >> 16) & 0xff;
    hash *= 16777619u;

    hash ^= (value >> 24) & 0xff;
    hash *= 16777619u;

    return hash;
}

static uint32_t hash_ipv4_fragment_key(struct rte_ipv4_hdr *ip_hdr) {
    uint32_t hash = 2166136261u;

    uint32_t src = rte_be_to_cpu_32(ip_hdr->src_addr);
    uint32_t dst = rte_be_to_cpu_32(ip_hdr->dst_addr);
    uint16_t id = rte_be_to_cpu_16(ip_hdr->packet_id);
    uint8_t proto = ip_hdr->next_proto_id;

    hash = fnv1a_u32(hash, src);
    hash = fnv1a_u32(hash, dst);
    hash = fnv1a_u32(hash, id);
    hash = fnv1a_u32(hash, proto);

    return hash;
}

// con trỏ data lấy từ rte_mbuf trỏ tới đầu vùng này:
/// Ethernet header | IPv4 header | TCP header | HTTP/TLS payload
/// Hàm này để phân phối packet cho worker dựa vào (src, dst, id, protocol_id)
/// Tính hash dựa trên bộ 4 kia rồi lấy phần trăm để tìm worker tương ứng
//Với IP fragment, các fragment sau thường không có TCP header đầy đủ để lấy port.
// Không dung 5 tuple hiện tại được -> tcp reassembly sẽ dùng
static uint32_t advanced_get_worker_id(struct rte_mbuf *packet) {
    uint8_t *data = rte_pktmbuf_mtod(packet, uint8_t *); // trỏ tới vùng data
    uint32_t packet_len = rte_pktmbuf_pkt_len(packet); // tổng độ dài packet
    if(packet_len < sizeof(struct rte_ether_hdr)) {
        return 0;
    }

    struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)data;
    if(rte_be_to_cpu_16(eth_hdr->ether_type) != RTE_ETHER_TYPE_IPV4) {
        return 0;
    }

    if(packet_len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr)) {
        return 0;
    }

    struct rte_ipv4_hdr *ip_hdr =
        (struct rte_ipv4_hdr *)(data + sizeof(struct rte_ether_hdr));

    uint32_t hash = hash_ipv4_fragment_key(ip_hdr); 

    return hash % worker_count;
}

static uint32_t advanced_get_worker_id_v2(struct rte_mbuf *packet) {
    struct rte_ether_hdr eth_hdr;
    struct rte_ipv4_hdr ip_hdr;

    if(!mbuf_read_copy(packet, 0, sizeof(eth_hdr), &eth_hdr)) {
        return 0;
    }

    if(rte_be_to_cpu_16(eth_hdr.ether_type) != RTE_ETHER_TYPE_IPV4) {
        return 0;
    }

    uint32_t ip_offset = sizeof(struct rte_ether_hdr);
    if(!mbuf_read_copy(packet, ip_offset, sizeof(ip_hdr), &ip_hdr)) {
        return 0;
    }

    uint8_t version = ip_hdr.version_ihl >> 4;
    uint8_t ihl = ip_hdr.version_ihl & 0x0f;

    if(version != 4 || ihl < 5) {
        return 0;
    }

    uint16_t ip_hdr_len = ihl * 4;
    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr.fragment_offset);
    bool mf = (frag_field & RTE_IPV4_HDR_MF_FLAG) != 0;
    bool has_frag_offset = (frag_field & RTE_IPV4_HDR_OFFSET_MASK) != 0;

    if(mf || has_frag_offset) {
        uint32_t hash = 2166136261u;

        hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.src_addr));
        hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.dst_addr));
        hash = fnv1a_u32(hash, rte_be_to_cpu_16(ip_hdr.packet_id));
        hash = fnv1a_u32(hash, ip_hdr.next_proto_id);

        return hash % worker_count;
    }

    if(ip_hdr.next_proto_id != IPPROTO_TCP) {
        return 0;
    }

    struct rte_tcp_hdr tcp_hdr;
    uint32_t tcp_offset = ip_offset + ip_hdr_len;

    if(!mbuf_read_copy(packet, tcp_offset, sizeof(tcp_hdr), &tcp_hdr)) {
        return 0;
    }

    uint32_t hash = 2166136261u;

    hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.src_addr));
    hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.dst_addr));
    hash = fnv1a_u32(hash, rte_be_to_cpu_16(tcp_hdr.src_port));
    hash = fnv1a_u32(hash, rte_be_to_cpu_16(tcp_hdr.dst_port));
    hash = fnv1a_u32(hash, ip_hdr.next_proto_id);

    return hash % worker_count;
}

static bool advanced_get_tcp_worker_id(
    struct rte_mbuf *packet,
    uint32_t *worker_id
) {
    struct rte_ether_hdr eth_hdr;
    struct rte_ipv4_hdr ip_hdr;
    struct rte_tcp_hdr tcp_hdr;

    if(worker_id == NULL) {
        return false;
    }

    if(!mbuf_read_copy(packet, 0, sizeof(eth_hdr), &eth_hdr)) {
        return false;
    }

    if(rte_be_to_cpu_16(eth_hdr.ether_type) != RTE_ETHER_TYPE_IPV4) {
        return false;
    }

    uint32_t ip_offset = sizeof(struct rte_ether_hdr);
    if(!mbuf_read_copy(packet, ip_offset, sizeof(ip_hdr), &ip_hdr)) {
        return false;
    }

    uint8_t version = ip_hdr.version_ihl >> 4;
    uint8_t ihl = ip_hdr.version_ihl & 0x0f;

    if(version != 4 || ihl < 5 || ip_hdr.next_proto_id != IPPROTO_TCP) {
        return false;
    }

    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr.fragment_offset);
    if((frag_field & RTE_IPV4_HDR_MF_FLAG) != 0 ||
       (frag_field & RTE_IPV4_HDR_OFFSET_MASK) != 0) {
        return false;
    }

    uint32_t tcp_offset = ip_offset + ihl * 4;
    if(!mbuf_read_copy(packet, tcp_offset, sizeof(tcp_hdr), &tcp_hdr)) {
        return false;
    }

    uint32_t hash = 2166136261u;

    hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.src_addr));
    hash = fnv1a_u32(hash, rte_be_to_cpu_32(ip_hdr.dst_addr));
    hash = fnv1a_u32(hash, rte_be_to_cpu_16(tcp_hdr.src_port));
    hash = fnv1a_u32(hash, rte_be_to_cpu_16(tcp_hdr.dst_port));
    hash = fnv1a_u32(hash, ip_hdr.next_proto_id);

    *worker_id = hash % worker_count;
    return true;
}

static bool should_try_tcp_reassembly(struct rte_mbuf *packet) {
    struct rte_ether_hdr eth_hdr;
    struct rte_ipv4_hdr ip_hdr;
    struct rte_tcp_hdr tcp_hdr;

    if(!mbuf_read_copy(packet, 0, sizeof(eth_hdr), &eth_hdr)) {
        return false;
    }

    if(rte_be_to_cpu_16(eth_hdr.ether_type) != RTE_ETHER_TYPE_IPV4) {
        return false;
    }

    uint32_t ip_offset = sizeof(struct rte_ether_hdr);
    if(!mbuf_read_copy(packet, ip_offset, sizeof(ip_hdr), &ip_hdr)) {
        return false;
    }

    uint8_t version = ip_hdr.version_ihl >> 4;
    uint8_t ihl = ip_hdr.version_ihl & 0x0f;

    if(version != 4 || ihl < 5 || ip_hdr.next_proto_id != IPPROTO_TCP) {
        return false;
    }

    uint16_t ip_hdr_len = ihl * 4;
    uint16_t ip_total_len = rte_be_to_cpu_16(ip_hdr.total_length);
    uint32_t tcp_offset = ip_offset + ip_hdr_len;

    if(!mbuf_read_copy(packet, tcp_offset, sizeof(tcp_hdr), &tcp_hdr)) {
        return false;
    }

    uint16_t tcp_hdr_len = ((tcp_hdr.data_off >> 4) & 0x0f) * 4;
    if(tcp_hdr_len < sizeof(struct rte_tcp_hdr) ||
       ip_total_len < ip_hdr_len + tcp_hdr_len) {
        return false;
    }

    uint16_t dst_port = rte_be_to_cpu_16(tcp_hdr.dst_port);
    uint16_t payload_len = ip_total_len - ip_hdr_len - tcp_hdr_len;

    return (payload_len > 0 && (dst_port == 80 || dst_port == 443));
}

static bool advanced_is_ipv4_fragment(struct rte_mbuf *packet) {
    struct rte_ether_hdr eth_hdr;
    struct rte_ipv4_hdr ip_hdr;

    if(!mbuf_read_copy(packet, 0, sizeof(eth_hdr), &eth_hdr)) {
        return false;
    }

    if(rte_be_to_cpu_16(eth_hdr.ether_type) != RTE_ETHER_TYPE_IPV4) {
        return false;
    }

    if(!mbuf_read_copy(
        packet,
        sizeof(struct rte_ether_hdr),
        sizeof(ip_hdr),
        &ip_hdr
    )) {
        return false;
    }

    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr.fragment_offset);

    return (frag_field & RTE_IPV4_HDR_MF_FLAG) != 0 ||
           (frag_field & RTE_IPV4_HDR_OFFSET_MASK) != 0;
}

int advanced_rx_thread(void *arg) {
    struct rte_mbuf *packets_rv[32];
    uint64_t next_burst_tsc = rte_rdtsc();
    uint64_t tsc_hz = rte_get_tsc_hz();

    while(1) {
        uint16_t packets_rv_cnt = rte_eth_rx_burst(0, 0, packets_rv, 32);
        if(packets_rv_cnt == 0) continue;

        uint64_t bytes_rv = 0;
        for(int i = 0; i < packets_rv_cnt; i++) {
            *packet_timestamp(packets_rv[i]) = rte_rdtsc();
            bytes_rv += rte_pktmbuf_pkt_len(packets_rv[i]);
            uint32_t worker_id = advanced_get_worker_id_v2(packets_rv[i]);  // worker để phân phối tới
            if(rte_ring_enqueue(worker_rings[worker_id], packets_rv[i]) < 0) { // ring đầy
                stats_ring_drop_add(rte_lcore_id(), 1);
                stats_drop_add(rte_lcore_id(), 1);
                rte_pktmbuf_free(packets_rv[i]);
            }
        }
        stats_rx_add(rte_lcore_id(), packets_rv_cnt, bytes_rv);

        uint64_t burst_cycles =
            bytes_rv * 8ULL * tsc_hz / ADVANCED_RX_RATE_LIMIT_BPS;
        uint64_t now = rte_rdtsc();

        if(next_burst_tsc < now) {
            next_burst_tsc = now;
        }

        next_burst_tsc += burst_cycles;
        while(rte_rdtsc() < next_burst_tsc) {
            rte_pause();
        }
    }

    return 0;
}

int advanced_worker_thread(void *arg){
    WorkerArg *w = (WorkerArg *)arg;
    struct rte_mbuf *packets[32];
    struct rte_mbuf *forward_packets[32];
    unsigned int core_id = rte_lcore_id();
    uint64_t cleanup_interval_cycles =
        rte_get_tsc_hz() * REASSEMBLY_CLEANUP_INTERVAL_MS / 1000ULL;
    uint64_t next_cleanup_tsc = rte_rdtsc() +
        cleanup_interval_cycles * ((uint64_t)w->worker_id + 1) / worker_count;

    atomic_fetch_add_explicit( // khởi động thread
        &workers_ready,
        1,
        memory_order_release
    );

    while(1) {
        uint64_t now = rte_rdtsc();
        if(now >= next_cleanup_tsc) {
            ip_reassembly_free_timeout((unsigned int)w->worker_id);
            tcp_reassembly_free_timeout((unsigned int)w->worker_id);
            next_cleanup_tsc = now + cleanup_interval_cycles;
        }

        unsigned int packets_cnt = rte_ring_dequeue_burst(
            w->packet_queue,
            (void **)packets,
            32,
            NULL
        );
        if(packets_cnt == 0) continue;
        unsigned int forward_cnt = 0;
        for(int i = 0; i < packets_cnt; i++) {
            uint32_t packet_len = rte_pktmbuf_pkt_len(packets[i]);
            bool is_fragment = advanced_is_ipv4_fragment(packets[i]);
            struct rte_mbuf *ip_packet = packets[i];

            if(is_fragment) {
                ip_packet = ip_reassembly_process(
                    (unsigned int)w->worker_id,
                    packets[i]
                );
            }

            if(ip_packet == NULL) {
                // printf("ADV IP REASM WAIT\n");
                // chưa đủ ip_fragment của packet này
                // packet là 1 fragment của 1 packet to và hiện chưa đủ fragemnt
                continue;
            }

            uint32_t target_worker;
            if(is_fragment &&
               advanced_get_tcp_worker_id(ip_packet, &target_worker) &&
               target_worker != (uint32_t)w->worker_id) {
                if(rte_ring_enqueue(worker_rings[target_worker], ip_packet) < 0) {
                    stats_ring_drop_add(core_id, 1);
                    stats_drop_add(core_id, 1);
                    rte_pktmbuf_free(ip_packet);
                }

                continue;
            }

            ParsedPacket parsed;
            char scan_target[SCAN_TARGET_SZ];
            TcpFlowSlot *tcp_flow = NULL;
            TcpReasmResult tcp_result = TCP_REASM_BYPASS;

            if(!parser_packet(
                ip_packet,
                &parsed,
                scan_target,
                sizeof(scan_target)
            )) {
                if(should_try_tcp_reassembly(ip_packet)) {
                    tcp_result = tcp_reassembly_process_ex(
                        (unsigned int)w->worker_id,
                        ip_packet,
                        scan_target,
                        sizeof(scan_target),
                        &parsed,
                        &tcp_flow
                    );
                } else {
                    parsed.type = PARSE_NON_DPI;
                }
            }

            if(tcp_result == TCP_REASM_WAIT) {
                // printf("ADV TCP REASM WAIT\n");
                continue;
            }

            if(tcp_result == TCP_REASM_CONSUMED_DROP) {
                // printf("ADV TCP REASM DROP\n");
                stats_drop_add(core_id, 1);
                stats_processed_add(core_id, 1, packet_len);
                continue;
            }

            if(tcp_result == TCP_REASM_CACHED_DROP) {
                stats_drop_add(core_id, 1);
                stats_processed_add(core_id, 1, packet_len);
                stats_latency_add(
                    core_id,
                    rte_rdtsc() - *packet_timestamp(ip_packet)
                );
                rte_pktmbuf_free(ip_packet);
                continue;
            }

            if(tcp_result == TCP_REASM_CACHED_FORWARD) {
                stats_processed_add(core_id, 1, packet_len);
                stats_latency_add(
                    core_id,
                    rte_rdtsc() - *packet_timestamp(ip_packet)
                );
                forward_packets[forward_cnt++] = ip_packet;
                continue;
            }

            if(parsed.type == PARSE_HTTP) {
                stats_http_add(core_id, 1);
            } else if(parsed.type == PARSE_HTTPS) {
                stats_https_add(core_id, 1);
            } else {
                // printf("ADV PARSE FAIL NON-DPI\n");
                stats_non_dpi_add(core_id, 1);
                stats_drop_add(core_id, 1);
                stats_processed_add(core_id, 1, packet_len);
                stats_latency_add(
                    core_id,
                    rte_rdtsc() - *packet_timestamp(ip_packet)
                );
                rte_pktmbuf_free(ip_packet);
                continue;
            }

            TRAFFIC traffic_type =
                parsed.type == PARSE_HTTP ? HTTP : HTTPS;

            DpiScanResult scan_result;

            bool scan_ok = dpi_engine_scan(
                traffic_type,
                scan_target,
                strlen(scan_target),
                w->scratch,
                &scan_result
            );

            if(match_log_enabled) {
                if(scan_ok && scan_result.matched) {
                    printf(
                        "ADV MATCH target=%s rule_id=%u action=%s\n",
                        scan_target,
                        scan_result.rule_id,
                        scan_result.action == DROP ? "DROP" : "FORWARD"
                    );
                } else if(scan_ok) {
                    printf(
                        "ADV NO MATCH target=%s action=FORWARD\n",
                        scan_target
                    );
                }
            }

            if(tcp_result != TCP_REASM_READY) {
                stats_processed_add(core_id, 1, packet_len);
                stats_latency_add(
                    core_id,
                    rte_rdtsc() - *packet_timestamp(ip_packet)
                );
            }

            if(!scan_ok || scan_result.action == DROP) {
                if(tcp_result == TCP_REASM_READY) {
                    tcp_reassembly_apply_action(tcp_flow, DROP, w->tx_queue);
                    continue;
                }

                stats_drop_add(core_id, 1);
                rte_pktmbuf_free(ip_packet);
                continue;
            }

            if(tcp_result == TCP_REASM_READY) {
                tcp_reassembly_apply_action(tcp_flow, FORWARD, w->tx_queue);
                continue;
            }

            forward_packets[forward_cnt++] = ip_packet;

        }
        if(forward_cnt > 0) {
            unsigned int enqueued = rte_ring_enqueue_burst(
                w->tx_queue,
                (void **)forward_packets,
                forward_cnt,
                NULL
            );

            if(enqueued < forward_cnt) {
                unsigned int dropped = forward_cnt - enqueued;

                stats_ring_drop_add(core_id, dropped);
                stats_drop_add(core_id, dropped);

                for(unsigned int i = enqueued; i < forward_cnt; i++) {
                    rte_pktmbuf_free(forward_packets[i]);
                }
            }
        }

    }
    return 0;
}

int advanced_tx_thread(void *arg) {
    return 0;
}



bool init_advanced_threads(void) {
    if(!check_lcore_count()) return false;

    unsigned int lcore_id = rte_lcore_id();
    int res;

    for(unsigned int i = 0; i < worker_count; i++) {
        worker_args[i].worker_id = i;
        worker_args[i].packet_queue = worker_rings[i];
        worker_args[i].tx_queue = tx_ring;

        if(!dpi_engine_clone_scratch(&worker_args[i].scratch)) {
            return false;
        }

        lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
        res = rte_eal_remote_launch(
            advanced_worker_thread,
            &worker_args[i],
            lcore_id
        );
        if(res < 0) return false;
    }

    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(tx_thread, NULL, lcore_id);
    if(res < 0) return false;

    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(stats_thread, NULL, lcore_id);
    if(res < 0) return false;

    while(atomic_load_explicit(
        &workers_ready,
        memory_order_acquire
    ) < worker_count) {
        rte_pause();
    }

    lcore_id = rte_get_next_lcore(lcore_id, 1, 0);
    res = rte_eal_remote_launch(advanced_rx_thread, NULL, lcore_id);

    return res == 0;
}

int advanced_entry(int argc, char **argv) {
    reassembly_pool = rte_pktmbuf_pool_create(
        "REASSEMBLY_POOL",
        REASSEMBLY_NUM_BUFS,
        MBUF_CACHE_SIZE,
        0,
        RTE_MBUF_DEFAULT_BUF_SIZE,
        rte_socket_id()
    );

    if (reassembly_pool == NULL) {
        return 1;
    }
    IpReassemblyMode ip_reasm_mode = parse_ip_reassembly_mode(argc, argv);

    if(!ip_reassembly_init(reassembly_pool, ip_reasm_mode, worker_count) ||
       !tcp_reassembly_init(worker_count) ||
       !init_advanced_threads()) return 1;
    rte_eal_mp_wait_lcore();
    return 0;
}



/// Entry Point
int main(int argc, char **argv) {

    if(!parse_worker_count(argc, argv) ||
    !parse_print_mode(argc, argv) ||
    !init_dpdk(argc, argv) ||
    !init_database()) return 1;

    if(is_advanced_mode(argc, argv)) {
        printf("Running scope: advanced\n");
        return advanced_entry(argc, argv);
    }
    
    printf("Running scope: basic\n");
    if(!init_threads()) return 1;

    
    rte_eal_mp_wait_lcore();
    return 0;
}
