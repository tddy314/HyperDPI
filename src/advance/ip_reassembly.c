#define IP_FRAG_BUCKET_NUM 1024
#define IP_FRAG_BUCKET_ENTRIES 4
#define IP_FRAG_MAX_ENTRIES (IP_FRAG_BUCKET_NUM * IP_FRAG_BUCKET_ENTRIES)
#define IP_FRAG_MAX_FRAGMENTS RTE_LIBRTE_IP_FRAG_MAX_FRAG
#define IP_FRAG_TIMEOUT_MS 1000
#define IP_FRAG_PREFETCH_OFFSET 3
#define FRAG_BUCKET_COUNT 4096
#define FRAG_BUCKET_SIZE 4
#define MAX_IP_HDR_LEN 60
#define MAX_PAYLOAD_LEN 65535

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_ip_frag.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_mempool.h>
#include <netinet/in.h>

#include "advance/ip_reassembly.h"

// static struct rte_ip_frag_tbl *ip_frag_tbl = NULL; // bảng fragmentation
// static struct rte_ip_frag_death_row ip_frag_death_row; // chứa các mbuf cần được free
static uint64_t ip_frag_timeout_cycles = 0;
static IpFragmentSlot frag_tbls[IP_REASM_MAX_WORKERS][FRAG_BUCKET_COUNT][FRAG_BUCKET_SIZE];
static struct rte_mempool *reassembly_pool = NULL;
static IpReassemblyMode ip_reasm_mode = IP_REASM_MODE_LINEARIZE;
static unsigned int ip_reasm_worker_count = 0;
static struct rte_ip_frag_tbl *worker_ip_frag_tbls[IP_REASM_MAX_WORKERS];
static struct rte_ip_frag_death_row worker_ip_frag_death_rows[IP_REASM_MAX_WORKERS];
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
    if(src == NULL) {
        return false;
    }

    if(src != dst) {
        memcpy(dst, src, len);
    }

    return true;
}

bool ip_reassembly_init(
    struct rte_mempool *mbuf_pool,
    IpReassemblyMode mode,
    unsigned int worker_count
) {
    if(worker_count == 0 || worker_count > IP_REASM_MAX_WORKERS) {
        return false;
    }

    reassembly_pool = mbuf_pool;
    ip_reasm_mode = mode;
    ip_reasm_worker_count = worker_count;
    timestamp_dynfield_offset = rte_mbuf_dynfield_lookup(
        "hyperdpi_timestamp",
        NULL
    );

    //số cycle mỗi giây của CPU timer.
    uint64_t tsc_hz = rte_get_tsc_hz();

    ip_frag_timeout_cycles = (tsc_hz * IP_FRAG_TIMEOUT_MS) / 1000;  //Đổi timeout từ ms sang cycles.

    // khởi tạo bảng fragmentation
    if(mode == IP_REASM_MODE_LINEARIZE) {
        for(unsigned int i = 0; i < worker_count; i++) {
            worker_ip_frag_tbls[i] = rte_ip_frag_table_create(
                IP_FRAG_BUCKET_NUM,
                IP_FRAG_BUCKET_ENTRIES,
                IP_FRAG_MAX_ENTRIES,
                ip_frag_timeout_cycles,
                rte_socket_id()
            );

            if(worker_ip_frag_tbls[i] == NULL) {
                for(unsigned int j = 0; j < i; j++) {
                    rte_ip_frag_table_destroy(worker_ip_frag_tbls[j]);
                    worker_ip_frag_tbls[j] = NULL;
                }
                return false;
            }

            worker_ip_frag_death_rows[i].cnt = 0;
        }
    } else {
        memset(frag_tbls, 0, sizeof(frag_tbls));
    }

    return true;
}


static void free_frag_slot(IpFragmentSlot *slot) {
    if (slot == NULL) {
        return;
    }

    if (slot->payload_buf != NULL) {
        rte_free(slot->payload_buf);
    }

    memset(slot, 0, sizeof(*slot));
}


void ip_reassembly_free_timeout_frg_tbl(unsigned int worker_id) {
    if(worker_id >= ip_reasm_worker_count) {
        return;
    }

    uint64_t now = rte_rdtsc();
    IpFragmentSlot (*frag_tbl)[FRAG_BUCKET_SIZE] = frag_tbls[worker_id];

    for (uint32_t bucket = 0; bucket < FRAG_BUCKET_COUNT; bucket++) {
        for (uint32_t i = 0; i < FRAG_BUCKET_SIZE; i++) {
            IpFragmentSlot *slot = &frag_tbl[bucket][i];

            if (!slot->used) {
                continue;
            }

            if (now - slot->last_seen_tsc > ip_frag_timeout_cycles) {
                free_frag_slot(slot);
            }
        }
    }
}

void ip_reassembly_cleanup_frg_tbl() {
    for(unsigned int worker_id = 0; worker_id < ip_reasm_worker_count; worker_id++) {
        IpFragmentSlot (*frag_tbl)[FRAG_BUCKET_SIZE] = frag_tbls[worker_id];

        for (uint32_t bucket = 0; bucket < FRAG_BUCKET_COUNT; bucket++) {
            for (uint32_t i = 0; i < FRAG_BUCKET_SIZE; i++) {
                IpFragmentSlot *slot = &frag_tbl[bucket][i];

                if (slot->used) {
                    free_frag_slot(slot);
                }
            }
        }
    }

    memset(frag_tbls, 0, sizeof(frag_tbls));
    reassembly_pool = NULL;
}

void ip_reassembly_free_timeout_linearize(unsigned int worker_id) {
    if (worker_id >= ip_reasm_worker_count ||
        worker_ip_frag_tbls[worker_id] == NULL) {
        return;
    }

    rte_ip_frag_table_del_expired_entries(
        worker_ip_frag_tbls[worker_id],
        &worker_ip_frag_death_rows[worker_id],
        rte_rdtsc()
    );

    rte_ip_frag_free_death_row(
        &worker_ip_frag_death_rows[worker_id],
        IP_FRAG_PREFETCH_OFFSET
    );
}

void ip_reassembly_cleanup_linearize() {
    for(unsigned int worker_id = 0; worker_id < ip_reasm_worker_count; worker_id++) {
        if (worker_ip_frag_tbls[worker_id] != NULL) {
            rte_ip_frag_table_destroy(worker_ip_frag_tbls[worker_id]);
            worker_ip_frag_tbls[worker_id] = NULL;
        }

        worker_ip_frag_death_rows[worker_id].cnt = 0;
    }
}



void ip_reassembly_free_timeout(unsigned int worker_id) {
    if (ip_reasm_mode == IP_REASM_MODE_LINEARIZE) {
        ip_reassembly_free_timeout_linearize(worker_id);
    } else {
        ip_reassembly_free_timeout_frg_tbl(worker_id);
    }
}


void ip_reassembly_cleanup() {
    if (ip_reasm_mode == IP_REASM_MODE_LINEARIZE) {
        ip_reassembly_cleanup_linearize();
    } else {
        ip_reassembly_cleanup_frg_tbl();
    }
}

/// Cách dùng dpdk có sẵn để resolve mbuf chain  
struct rte_mbuf *ip_reassembly_process_using_linearize(
    unsigned int worker_id,
    struct rte_mbuf *packet
) {
    if(worker_id >= ip_reasm_worker_count) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    if(packet == NULL) {
        return NULL;
    }
    if(rte_pktmbuf_data_len(packet) < rte_pktmbuf_pkt_len(packet)) {
        if(rte_pktmbuf_linearize(packet) < 0) { // dồn về mbuf đầu nếu không được thì drop
            rte_pktmbuf_free(packet);
            return NULL;
        }
    }

    uint32_t packet_len = rte_pktmbuf_pkt_len(packet); // packet_len sau dồn

    if(packet_len < sizeof(struct rte_ether_hdr)) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    uint8_t *data = rte_pktmbuf_mtod(packet, uint8_t *);

    struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)data;

    if(rte_be_to_cpu_16(eth_hdr->ether_type) != RTE_ETHER_TYPE_IPV4) {
        return packet;
    }

    struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(data + sizeof(struct rte_ether_hdr));
    uint8_t version = ip_hdr->version_ihl >> 4;
    uint8_t ihl = ip_hdr->version_ihl & 0x0f;

    if(version != 4 || ihl < 5) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    uint16_t ip_hdr_len = ihl * 4;
    if(packet_len < sizeof(struct rte_ether_hdr) + ip_hdr_len) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    uint16_t ip_total_len = rte_be_to_cpu_16(ip_hdr->total_length);
    if(ip_total_len < ip_hdr_len) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    if(packet_len < sizeof(struct rte_ether_hdr) + ip_total_len) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr->fragment_offset); // lấy frag field
    bool more_fragments = (frag_field & RTE_IPV4_HDR_MF_FLAG) != 0; // cờ mf, 3 bit nhỏ

    uint16_t frag_offset = frag_field & RTE_IPV4_HDR_OFFSET_MASK; // 13 bit lớn

    if(!more_fragments && frag_offset == 0) { // packet không bị fragment
        return packet;
    }

    packet->l2_len = sizeof(struct rte_ether_hdr);
    packet->l3_len = ip_hdr_len;
    
    // đưa fragment vào bảng
    struct rte_mbuf *reassembled = rte_ipv4_frag_reassemble_packet(
        worker_ip_frag_tbls[worker_id],
        &worker_ip_frag_death_rows[worker_id],
        packet,
        rte_rdtsc(),
        ip_hdr
    );

    rte_ip_frag_free_death_row( // free những cái bị time out
        &worker_ip_frag_death_rows[worker_id],
        IP_FRAG_PREFETCH_OFFSET
    );

    return reassembled;
}

/// OVERALL CASE



static uint32_t hash_frag_key(IpKey key) {
    uint32_t h = 2166136261u; // FNV offset basis

    h ^= key.src_ip;
    h *= 16777619u;

    h ^= key.dst_ip;
    h *= 16777619u;

    h ^= (uint32_t)key.protocol_id;
    h *= 16777619u;

    h ^= (uint32_t)key.id;
    h *= 16777619u;

    // final mix
    h ^= h >> 16;
    h *= 0x7feb352d;
    h ^= h >> 15;
    h *= 0x846ca68b;
    h ^= h >> 16;

    return h;
}

static bool same_frag_key(const IpFragmentSlot *slot, IpKey key) {
    IpKey slot_key = slot->key;
    return (
        slot_key.dst_ip == key.dst_ip &&
        slot_key.src_ip == key.src_ip && 
        slot_key.id == key.id &&
        slot_key.protocol_id == key.protocol_id 
    );
}

static void init_frag_slot(
    IpFragmentSlot *slot, 
    IpKey key, 
    uint64_t now,
    struct rte_ether_hdr *eth_hdr,
    uint8_t *ip_hdr_raw,
    uint16_t ip_hdr_len
) {
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->key = key;
    slot->last_seen_tsc = now;

    slot->eth_hdr = *eth_hdr;
    memcpy(slot->ip_hdr_raw, ip_hdr_raw, ip_hdr_len);
    slot->ip_hdr_len = ip_hdr_len;

    slot->payload_buf = NULL;
    slot->payload_capacity = 0;

    slot->has_last_fragment = false;
    slot->total_payload_len = 0;
    slot->timestamp_tsc = 0;
    memset(slot->bit_range, 0, sizeof(slot->bit_range));
    
}

static IpFragmentSlot *find_or_create_slot(
    IpFragmentSlot frag_tbl[FRAG_BUCKET_COUNT][FRAG_BUCKET_SIZE],
    IpKey key, 
    uint64_t now,     
    struct rte_ether_hdr *eth_hdr,
    uint8_t *ip_hdr_raw,
    uint16_t ip_hdr_len
) {
    uint32_t bucket_id = hash_frag_key(key) % FRAG_BUCKET_COUNT;
    IpFragmentSlot *free_slot = NULL;

    for(int i = 0; i < FRAG_BUCKET_SIZE; i++) {
        IpFragmentSlot *slot = &frag_tbl[bucket_id][i];
        if(slot->used) {
            if(same_frag_key(slot, key)) {
                slot->last_seen_tsc = now;
                return slot;
            }
        } else if(free_slot == NULL) free_slot = slot;
    }
    if(free_slot != NULL) {
        init_frag_slot(
            free_slot,
            key,
            now,
            eth_hdr,
            ip_hdr_raw,
            ip_hdr_len
        );
        return free_slot;
    }

    return NULL;
}




static bool is_ipv4_fragment(const struct rte_ipv4_hdr *ip_hdr) {
    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr->fragment_offset);
    bool mf = (frag_field & RTE_IPV4_HDR_MF_FLAG) != 0; // cờ mf, 3 bit nhỏ

    uint16_t frag_offset = frag_field & RTE_IPV4_HDR_OFFSET_MASK; // 13 bit lớn

    return !(!mf && !frag_offset);
}

static bool ensure_payload_capacity(IpFragmentSlot *slot, uint32_t needed_size) {
    if(needed_size > MAX_PAYLOAD_LEN) return false;

    if(slot->payload_capacity >= needed_size) return true;

    uint32_t new_cap = slot->payload_capacity;

    if(new_cap == 0) new_cap = 1;
    while(new_cap < needed_size) {
        new_cap <<= 1;
    }
    if(new_cap > MAX_PAYLOAD_LEN) return false;

    uint8_t *new_buf = rte_realloc(slot->payload_buf, new_cap, 0);

    if(new_buf == NULL) return false;

    slot->payload_buf = new_buf;
    slot->payload_capacity = new_cap;

    return true;
}

static bool copy_fragment_payload(
    IpFragmentSlot *slot,
    struct rte_mbuf *packet,
    uint32_t fragment_payload_offset,
    uint32_t fragment_payload_len,
    uint32_t reassembly_offset
) {
    if(slot == NULL || packet == NULL || slot->payload_buf == NULL) {
        return false;
    }

    if(reassembly_offset + fragment_payload_len > slot->payload_capacity) {
        return false;
    }

    return mbuf_read_copy(
        packet, 
        fragment_payload_offset,
        fragment_payload_len,
        slot->payload_buf + reassembly_offset
    );
}

static void mark_fragment_received(
    IpFragmentSlot *slot,
    uint32_t start,
    uint32_t len
) {
    uint32_t end = start + len; 
    /// [start, end)
    uint32_t start_block = start / 8;
    uint32_t end_block = (end + 7)/ 8;
    for(uint32_t i = start_block; i < end_block; i++) {
        uint32_t x = i / 64;
        uint32_t y = i % 64;
        slot->bit_range[x] |= (1ULL << y);
    }
}

static bool is_fragment_complete(const IpFragmentSlot *slot) {
    if(!slot->has_last_fragment) return false;
    uint32_t last_block = (slot->total_payload_len + 7) / 8;


    for(int i = 0; i < last_block / 64; i++) {
        if(slot->bit_range[i] != UINT64_MAX) return false;
    }

    uint32_t remain_bits = last_block % 64;
    if(remain_bits > 0) {
        uint64_t mask = (1ULL << remain_bits) - 1;

        if ((slot->bit_range[last_block / 64] & mask) != mask) {
            return false;
        }

    }

    return true;
}

static struct rte_mbuf *build_reassembled_packet(IpFragmentSlot *slot) {
    uint32_t header_len = sizeof(struct rte_ether_hdr) + slot->ip_hdr_len;

    uint32_t packet_len = header_len + slot->total_payload_len;

    uint8_t header_buf[sizeof(struct rte_ether_hdr) + MAX_IP_HDR_LEN];

    memcpy(header_buf, &slot->eth_hdr, sizeof(struct rte_ether_hdr)); // copy eth_header vào header_buf
    memcpy( // copy ip_header vào header_buf
        header_buf + sizeof(struct rte_ether_hdr),
        slot->ip_hdr_raw,
        slot->ip_hdr_len
    );

    struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(header_buf + sizeof(struct rte_ether_hdr));

    ip_hdr->total_length = rte_cpu_to_be_16(slot->ip_hdr_len + slot->total_payload_len);

    ip_hdr->fragment_offset = 0;
    ip_hdr->hdr_checksum = 0;
    ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);

    struct rte_mbuf *head = rte_pktmbuf_alloc(reassembly_pool);
    if (head == NULL) {
        return NULL;
    }

    struct rte_mbuf *cur = head;
    uint32_t copied = 0;
    uint16_t nb_segs = 1;

    while (copied < packet_len) {
        uint16_t room = rte_pktmbuf_tailroom(cur);
        uint32_t remain = packet_len - copied;
        uint16_t to_copy = room;

        if (to_copy > remain) {
            to_copy = (uint16_t)remain;
        }

        uint8_t *dst = rte_pktmbuf_append(cur, to_copy);
        if (dst == NULL) {
            rte_pktmbuf_free(head);
            return NULL;
        }

        if (copied < header_len) {
            uint32_t header_remain = header_len - copied;
            uint32_t header_copy = to_copy;

            if (header_copy > header_remain) {
                header_copy = header_remain;
            }

            memcpy(dst, header_buf + copied, header_copy);

            if (to_copy > header_copy) {
                uint32_t payload_copy = to_copy - header_copy;

                memcpy(
                    dst + header_copy,
                    slot->payload_buf,
                    payload_copy
                );
            }
        } else {
            uint32_t payload_offset = copied - header_len;

            memcpy(
                dst,
                slot->payload_buf + payload_offset,
                to_copy
            );
        }

        copied += to_copy;

        if (copied < packet_len) {
            struct rte_mbuf *next = rte_pktmbuf_alloc(reassembly_pool);
            if (next == NULL) {
                rte_pktmbuf_free(head);
                return NULL;
            }

            cur->next = next;
            cur = next;
            nb_segs++;
        }
    }

    head->pkt_len = packet_len;
    head->nb_segs = nb_segs;
    head->l2_len = sizeof(struct rte_ether_hdr);
    head->l3_len = slot->ip_hdr_len;

    if(timestamp_dynfield_offset >= 0) {
        *packet_timestamp(head) = slot->timestamp_tsc;
    }

    return head;
}

static bool read_packet_headers(
    struct rte_mbuf *packet,
    struct rte_ether_hdr *eth_hdr,
    uint8_t *ip_hdr_raw,
    uint16_t *ip_hdr_len
) {
    uint32_t ip_offset = sizeof(struct rte_ether_hdr);
    if(!mbuf_read_copy(packet, 0, sizeof(*eth_hdr), eth_hdr)) {
        return false;
    }

    if (rte_be_to_cpu_16(eth_hdr->ether_type) != RTE_ETHER_TYPE_IPV4) {
        return false;
    }

    struct rte_ipv4_hdr tmp_ip;

    if(!mbuf_read_copy(packet, ip_offset, sizeof(tmp_ip), &tmp_ip)) {
        return false;
    }

    uint8_t version = tmp_ip.version_ihl >> 4;
    uint8_t ihl = tmp_ip.version_ihl & 0x0f;

    if (version != 4 || ihl < 5) {
        return false;
    }

    *ip_hdr_len = ihl * 4;

    if (*ip_hdr_len > 60) { // IPv4 tối đa 60 bytes
        return false;
    }

    if(!mbuf_read_copy(packet, ip_offset, *ip_hdr_len, ip_hdr_raw)) { // thử đọc tối đa
        return false;
    }

    return true;
}

struct rte_mbuf *ip_reassembly_process_overall(
    unsigned int worker_id,
    struct rte_mbuf *packet
) {
    if(worker_id >= ip_reasm_worker_count) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    IpFragmentSlot (*frag_tbl)[FRAG_BUCKET_SIZE] = frag_tbls[worker_id];
    struct rte_ether_hdr eth_hdr;
    uint8_t ip_hdr_raw[MAX_IP_HDR_LEN];
    uint16_t ip_hdr_len;

    if(!read_packet_headers(packet, &eth_hdr, ip_hdr_raw, &ip_hdr_len)) {
        return packet;
    }

    struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)ip_hdr_raw;
    if(!is_ipv4_fragment(ip_hdr)) return packet;

    uint16_t frag_field = rte_be_to_cpu_16(ip_hdr->fragment_offset);
    uint16_t ip_total_len = rte_be_to_cpu_16(ip_hdr->total_length);
    uint32_t fragment_payload_offset = sizeof(struct rte_ether_hdr) + ip_hdr_len;
    uint32_t fragment_payload_len = ip_total_len - ip_hdr_len;
    uint32_t reassembly_offset = (frag_field & RTE_IPV4_HDR_OFFSET_MASK) * 8;
    bool mf = (frag_field & RTE_IPV4_HDR_MF_FLAG) != 0;

    if (mf && (fragment_payload_len % 8 != 0)) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    IpKey key = {
        .src_ip = ip_hdr->src_addr,
        .dst_ip = ip_hdr->dst_addr,
        .protocol_id = ip_hdr->next_proto_id,
        .id = ip_hdr->packet_id
    };

    uint64_t now = rte_rdtsc();
    IpFragmentSlot *slot = find_or_create_slot(
        frag_tbl,
        key,
        now,
        &eth_hdr,
        ip_hdr_raw,
        ip_hdr_len
    );
    
    if(slot == NULL) {
        rte_pktmbuf_free(packet);
        return NULL;
    }

    if(timestamp_dynfield_offset >= 0) {
        uint64_t fragment_tsc = *packet_timestamp(packet);

        if(slot->timestamp_tsc == 0 ||
           fragment_tsc < slot->timestamp_tsc) {
            slot->timestamp_tsc = fragment_tsc;
        }
    }

    uint32_t needed_size = reassembly_offset + fragment_payload_len;

    if (!ensure_payload_capacity(slot, needed_size)) {
        free_frag_slot(slot);
        rte_pktmbuf_free(packet);
        return NULL;
    }

    if (!copy_fragment_payload(
        slot,
        packet,
        fragment_payload_offset,
        fragment_payload_len,
        reassembly_offset
    )) {
        free_frag_slot(slot);
        rte_pktmbuf_free(packet);
        return NULL;
    }

    mark_fragment_received(
        slot,
        reassembly_offset,
        fragment_payload_len
    );

    if (!mf) { // fragment cuối
        slot->has_last_fragment = true;
        slot->total_payload_len = reassembly_offset + fragment_payload_len;
    }
    slot->last_seen_tsc = now;
    rte_pktmbuf_free(packet);

    if (!is_fragment_complete(slot)) {
        return NULL;
    }

    struct rte_mbuf *new_packet = build_reassembled_packet(slot);
    free_frag_slot(slot);
    return new_packet;
}



///NOTE : 
// Khi nhận 1 gói tin -> có thể là 1 fragment của 1 gói tin to hơn hoặc là cả 1 gói tin hoàn chỉnh
/// qua dpdk biến về chuỗi mbufs 
// mỗi mbuf quản lý 1 phần gói tin ban đầu 
// một gói tin có thể chiếm nhiều mbuf
// rx luôn nhận mbuf đầu của gói tin 
/// không bị fragment: Ethernet header | IPv4 header | IP payload fragment(tcp header coi như payload)
/// bị fragment: 
// ip fragment đầu: Ethernet header | IPv4 header | TCP header | một phần HTTP/TLS payload
// các fragment sau: Ethernet header | IPv4 header | phần tiếp theo của TCP segment data
// 1. Lấy Ethernet header
// 2. Check ether_type == IPv4
// 3. Lấy IPv4 header
// 4. Đọc field fragment_offset
struct rte_mbuf *ip_reassembly_process(unsigned int worker_id, struct rte_mbuf *packet) {
    if (ip_reasm_mode == IP_REASM_MODE_LINEARIZE) {
        return ip_reassembly_process_using_linearize(worker_id, packet);
    }

    return ip_reassembly_process_overall(worker_id, packet);
}
