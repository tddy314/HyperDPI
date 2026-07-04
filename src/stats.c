#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdbool.h>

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

    _Atomic uint64_t processed_packets;
    _Atomic uint64_t processed_bytes;

    _Atomic uint64_t latency_samples;
    _Atomic uint64_t latency_total_cycles;
    _Atomic uint64_t latency_within_1ms;
    _Atomic uint64_t latency_over_1ms;
    _Atomic uint64_t latency_max_cycles;
    _Atomic uint64_t latency_interval_epoch;
    _Atomic uint64_t latency_interval_max_cycles;

    _Atomic uint64_t forwarded;
    _Atomic uint64_t dropped;
    _Atomic uint64_t ring_dropped;
} __rte_cache_aligned CoreStats;

static CoreStats core_stats[RTE_MAX_LCORE];
static _Atomic uint64_t latency_report_epoch;
static _Atomic bool print_enabled = true;

void stats_set_print_enabled(bool enabled) {
    atomic_store_explicit(
        &print_enabled,
        enabled,
        memory_order_relaxed
    );
}

static void atomic_update_max(
    _Atomic uint64_t *counter,
    uint64_t value
) {
    uint64_t current_max = atomic_load_explicit(
        counter,
        memory_order_relaxed
    );

    while(value > current_max &&
          !atomic_compare_exchange_weak_explicit(
              counter,
              &current_max,
              value,
              memory_order_relaxed,
              memory_order_relaxed
          )) {
    }
}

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

void stats_processed_add(
    unsigned int core_id,
    uint64_t packet_count,
    uint64_t byte_count
) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].processed_packets,
        packet_count,
        memory_order_relaxed
    );

    atomic_fetch_add_explicit(
        &core_stats[core_id].processed_bytes,
        byte_count,
        memory_order_relaxed
    );
}

void stats_latency_add(unsigned int core_id, uint64_t latency_cycles) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].latency_samples,
        1,
        memory_order_relaxed
    );

    atomic_fetch_add_explicit(
        &core_stats[core_id].latency_total_cycles,
        latency_cycles,
        memory_order_relaxed
    );

    if(latency_cycles <= rte_get_tsc_hz() / 1000) {
        atomic_fetch_add_explicit(
            &core_stats[core_id].latency_within_1ms,
            1,
            memory_order_relaxed
        );
    } else {
        atomic_fetch_add_explicit(
            &core_stats[core_id].latency_over_1ms,
            1,
            memory_order_relaxed
        );
    }

    atomic_update_max(
        &core_stats[core_id].latency_max_cycles,
        latency_cycles
    );

    uint64_t current_epoch = atomic_load_explicit(
        &latency_report_epoch,
        memory_order_relaxed
    );

    uint64_t core_epoch = atomic_load_explicit(
        &core_stats[core_id].latency_interval_epoch,
        memory_order_relaxed
    );

    if(core_epoch != current_epoch) {
        atomic_store_explicit(
            &core_stats[core_id].latency_interval_max_cycles,
            0,
            memory_order_relaxed
        );
        atomic_store_explicit(
            &core_stats[core_id].latency_interval_epoch,
            current_epoch,
            memory_order_relaxed
        );
    }

    atomic_update_max(
        &core_stats[core_id].latency_interval_max_cycles,
        latency_cycles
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

void stats_ring_drop_add(unsigned int core_id, uint64_t packet_count) {
    atomic_fetch_add_explicit(
        &core_stats[core_id].ring_dropped,
        packet_count,
        memory_order_relaxed
    );
}

int stats_thread(void *arg) {
    uint64_t pre_packets = 0;
    uint64_t pre_bytes = 0;
    uint64_t pre_processed_packets = 0;
    uint64_t pre_processed_bytes = 0;
    uint64_t pre_latency_samples = 0;
    uint64_t pre_latency_total_cycles = 0;
    uint64_t pre_latency_within_1ms = 0;
    uint64_t pre_latency_over_1ms = 0;
    uint64_t pre_tsc = rte_rdtsc();
    uint64_t report_number = 0;

    while(1) {
        rte_delay_ms(1000);
        uint64_t total_packets = 0;
        uint64_t total_bytes = 0;
        uint64_t total_http = 0;
        uint64_t total_https = 0;
        uint64_t total_non_dpi = 0;
        uint64_t total_processed_packets = 0;
        uint64_t total_processed_bytes = 0;
        uint64_t total_latency_samples = 0;
        uint64_t total_latency_cycles = 0;
        uint64_t total_latency_within_1ms = 0;
        uint64_t total_latency_over_1ms = 0;
        uint64_t total_latency_max_cycles = 0;
        uint64_t interval_latency_max_cycles = 0;
        uint64_t total_forwarded = 0;
        uint64_t total_dropped = 0;
        uint64_t total_ring_dropped = 0;
        uint64_t current_latency_epoch = atomic_load_explicit(
            &latency_report_epoch,
            memory_order_relaxed
        );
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

            total_processed_packets += atomic_load_explicit(
                &core_stats[core_id].processed_packets,
                memory_order_relaxed
            );

            total_processed_bytes += atomic_load_explicit(
                &core_stats[core_id].processed_bytes,
                memory_order_relaxed
            );

            total_latency_samples += atomic_load_explicit(
                &core_stats[core_id].latency_samples,
                memory_order_relaxed
            );

            total_latency_cycles += atomic_load_explicit(
                &core_stats[core_id].latency_total_cycles,
                memory_order_relaxed
            );

            total_latency_within_1ms += atomic_load_explicit(
                &core_stats[core_id].latency_within_1ms,
                memory_order_relaxed
            );

            total_latency_over_1ms += atomic_load_explicit(
                &core_stats[core_id].latency_over_1ms,
                memory_order_relaxed
            );

            uint64_t core_latency_max = atomic_load_explicit(
                &core_stats[core_id].latency_max_cycles,
                memory_order_relaxed
            );
            if(core_latency_max > total_latency_max_cycles) {
                total_latency_max_cycles = core_latency_max;
            }

            uint64_t core_interval_epoch = atomic_load_explicit(
                &core_stats[core_id].latency_interval_epoch,
                memory_order_relaxed
            );
            if(core_interval_epoch == current_latency_epoch) {
                uint64_t core_interval_max = atomic_load_explicit(
                    &core_stats[core_id].latency_interval_max_cycles,
                    memory_order_relaxed
                );
                if(core_interval_max > interval_latency_max_cycles) {
                    interval_latency_max_cycles = core_interval_max;
                }
            }

            total_forwarded += atomic_load_explicit(
                &core_stats[core_id].forwarded,
                memory_order_relaxed
            );

            total_dropped += atomic_load_explicit(
                &core_stats[core_id].dropped,
                memory_order_relaxed
            );

            total_ring_dropped += atomic_load_explicit(
                &core_stats[core_id].ring_dropped,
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

        double processing_pps =
            (double)(total_processed_packets - pre_processed_packets) /
            elapsed_seconds;

        double processing_mbps =
            (double)(total_processed_bytes - pre_processed_bytes) * 8.0 /
            elapsed_seconds /
            1000000.0;

        uint64_t interval_latency_samples =
            total_latency_samples - pre_latency_samples;
        uint64_t interval_latency_cycles =
            total_latency_cycles - pre_latency_total_cycles;
        uint64_t interval_latency_within_1ms =
            total_latency_within_1ms - pre_latency_within_1ms;
        uint64_t interval_latency_over_1ms =
            total_latency_over_1ms - pre_latency_over_1ms;

        double average_latency_us = 0.0;
        double latency_within_1ms_percent = 0.0;
        double latency_over_1ms_percent = 0.0;
        if(interval_latency_samples > 0) {
            average_latency_us =
                (double)interval_latency_cycles /
                (double)interval_latency_samples *
                1000000.0 /
                (double)rte_get_tsc_hz();

            latency_within_1ms_percent =
                (double)interval_latency_within_1ms * 100.0 /
                (double)interval_latency_samples;
            latency_over_1ms_percent =
                (double)interval_latency_over_1ms * 100.0 /
                (double)interval_latency_samples;
        }

        double max_latency_us =
            (double)total_latency_max_cycles *
            1000000.0 /
            (double)rte_get_tsc_hz();

        double interval_max_latency_us =
            (double)interval_latency_max_cycles *
            1000000.0 /
            (double)rte_get_tsc_hz();

        report_number++;

        if(atomic_load_explicit(&print_enabled, memory_order_relaxed)) {
            printf("\n[Stats #%" PRIu64 "]\n", report_number);

            printf(
                "RX: %.2f Mbps | %.0f PPS | "
                "Processed: %.2f Mbps | %.0f PPS\n",
                throughput_mbps,
                pps,
                processing_mbps,
                processing_pps
            );

            printf(
                "Total: %" PRIu64 " | Processed-Total: %" PRIu64
                " | HTTP: %" PRIu64 " | HTTPS: %" PRIu64
                " | Non-DPI: %" PRIu64 "\n",
                total_packets,
                total_processed_packets,
                total_http,
                total_https,
                total_non_dpi
            );

            printf(
                "Forwarded: %" PRIu64 " | Dropped: %" PRIu64
                " | Ring-Drop: %" PRIu64 "\n",
                total_forwarded,
                total_dropped,
                total_ring_dropped
            );

            printf(
                "Latency Avg: %.2f us | Interval-Max: %.2f us | "
                "Overall-Max: %.2f us | Samples: %" PRIu64 "\n",
                average_latency_us,
                interval_max_latency_us,
                max_latency_us,
                interval_latency_samples
            );

            printf(
                "Latency Packets: %" PRIu64 " | <= 1 ms: %" PRIu64
                " (%.2f%%) | > 1 ms: %" PRIu64 " (%.2f%%)\n",
                interval_latency_samples,
                interval_latency_within_1ms,
                latency_within_1ms_percent,
                interval_latency_over_1ms,
                latency_over_1ms_percent
            );
        }

        atomic_fetch_add_explicit(
            &latency_report_epoch,
            1,
            memory_order_relaxed
        );

        pre_packets = total_packets;
        pre_bytes = total_bytes;
        pre_processed_packets = total_processed_packets;
        pre_processed_bytes = total_processed_bytes;
        pre_latency_samples = total_latency_samples;
        pre_latency_total_cycles = total_latency_cycles;
        pre_latency_within_1ms = total_latency_within_1ms;
        pre_latency_over_1ms = total_latency_over_1ms;
        pre_tsc = current_tsc;
    }
    return 0;
}

int advanced_stats_thread(void *arg) {
    return stats_thread(arg);
}
