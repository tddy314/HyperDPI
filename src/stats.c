#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdatomic.h>

#include <rte_common.h>
#include <rte_lcore.h>
#include <rte_cycles.h>
#include "stats.h"

typedef struct {
    _Atomic uint64_t rx_packets;
    _Atomic uint64_t rx_bytes;

    _Atomic uint64_t http;
    _Atomic uint64_t https;
    _Atomic uint64_t non_dpi;

    _Atomic uint64_t forwarded;
    _Atomic uint64_t dropped;
} __rte_cache_aligned CoreStats;

static CoreStats core_stats[RTE_MAX_LCORE];

void stats_rx_add(
    unsigned int core_id,
    uint64_t packet_count,
    uint64_t byte_count
) {
    
    atomic_fetch_add_explicit(
        &core_stats[core_id].rx_packets,
        packet_count,
        memory_order_relaxed
    );

    atomic_fetch_add_explicit(
        &core_stats[core_id].rx_bytes,
        byte_count,
        memory_order_relaxed
    );
}

void stats_http_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].http,
        packet_count,
        memory_order_relaxed
    );
}
void stats_https_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].https,
        packet_count,
        memory_order_relaxed
    );
}
void stats_non_dpi_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].non_dpi,
        packet_count,
        memory_order_relaxed
    );
}

void stats_forward_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].forwarded,
        packet_count,
        memory_order_relaxed
    );
}
void stats_drop_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].dropped,
        packet_count,
        memory_order_relaxed
    );
}

int stats_thread(void *arg) {
    uint64_t pre_packets = 0;
    uint64_t pre_bytes = 0;
    uint64_t pre_tsc = rte_rdtsc();

    while(1) {
        rte_delay_ms(1000);
        uint64_t total_packets = 0;
        uint64_t total_bytes = 0;
        uint64_t total_http = 0;
        uint64_t total_https = 0;
        uint64_t total_non_dpi = 0;
        uint64_t total_forwarded = 0;
        uint64_t total_dropped = 0;
        int core_id;
        RTE_LCORE_FOREACH(core_id) {
            total_packets += atomic_load_explicit(
                &core_stats[core_id].rx_packets,
                memory_order_relaxed
            );

            total_bytes += atomic_load_explicit(
                &core_stats[core_id].rx_bytes,
                memory_order_relaxed
            );

            total_http += atomic_load_explicit(
                &core_stats[core_id].http,
                memory_order_relaxed
            );

            total_https += atomic_load_explicit(
                &core_stats[core_id].https,
                memory_order_relaxed
            );

            total_non_dpi += atomic_load_explicit(
                &core_stats[core_id].non_dpi,
                memory_order_relaxed
            );

            total_forwarded += atomic_load_explicit(
                &core_stats[core_id].forwarded,
                memory_order_relaxed
            );

            total_dropped += atomic_load_explicit(
                &core_stats[core_id].dropped,
                memory_order_relaxed
            );
        }
        uint64_t current_tsc = rte_rdtsc();

        double elapsed_seconds =
            (double)(current_tsc - pre_tsc) /
            (double)rte_get_tsc_hz();

        double pps =
            (double)(total_packets - pre_packets) /
            elapsed_seconds;

        double throughput_mbps =
            (double)(total_bytes - pre_bytes) * 8.0 /
            elapsed_seconds /
            1000000.0;

        printf(
            "Throughput: %.2f Mbps | PPS: %.0f | "
            "Total: %" PRIu64 " | HTTP: %" PRIu64
            " | HTTPS: %" PRIu64 " | Non-DPI: %" PRIu64
            " | Forwarded: %" PRIu64 " | Dropped: %" PRIu64 "\n",
            throughput_mbps,
            pps,
            total_packets,
            total_http,
            total_https,
            total_non_dpi,
            total_forwarded,
            total_dropped
        );

        pre_packets = total_packets;
        pre_bytes = total_bytes;
        pre_tsc = current_tsc;
    }
    return 0;
}