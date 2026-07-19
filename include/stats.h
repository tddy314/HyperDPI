

#ifndef STATS_H
#define STATS_H
#include <stdint.h>
#include <stdbool.h>


void stats_rx_add(
    unsigned int core_id,
    uint64_t packet_count,
    uint64_t byte_count
);

void stats_http_add(unsigned int core_id, uint64_t packet_count);
void stats_https_add(unsigned int core_id, uint64_t packet_count);
void stats_non_dpi_add(unsigned int core_id, uint64_t packet_count);

void stats_processed_add(
    unsigned int core_id,
    uint64_t packet_count,
    uint64_t byte_count
);
void stats_latency_add(unsigned int core_id, uint64_t latency_cycles);

void stats_forward_add(unsigned int core_id, uint64_t packet_count);
void stats_drop_add(unsigned int core_id, uint64_t packet_count);
void stats_ring_drop_add(unsigned int core_id, uint64_t packet_count);

void stats_set_print_enabled(bool enabled);

int stats_thread(void *arg);

int advanced_stats_thread(void *arg);
#endif
