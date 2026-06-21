#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include<hs/hs.h>
#include "pattern.h"
#include "main.h"
#include <stdbool.h>
#include <stddef.h>
#include <limits.h>

typedef struct {
    bool matched;
    unsigned int rule_id;
    unsigned int priority;
    ACTION action;
} DpiScanResult;

bool dpi_engine_init(Pattern *patterns, int pattern_sz);

bool dpi_engine_clone_scratch(hs_scratch_t **clone_scratch);

bool dpi_engine_scan(
    TRAFFIC traffic_type,
    const char *data,
    size_t data_len,
    hs_scratch_t *scratch,
    DpiScanResult *result
);
void dpi_engine_destroy(void);
#endif
