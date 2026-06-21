#include<hs/hs.h>
#include<stdio.h>
#include<string.h> 
#include <stdbool.h>
#include <limits.h>
#include "pattern.h"
#include "main.h"
#include "dpi_engine.h"

const char *regexs[MAX_PATTERN_SIZE];
unsigned int flags[MAX_PATTERN_SIZE];
unsigned int ids[MAX_PATTERN_SIZE];

static hs_database_t *db = NULL;
static hs_scratch_t *scratch = NULL;

typedef struct {
    TRAFFIC traffic_type;
    unsigned int priority;
    ACTION action;
} RuleMetadata;

typedef struct {
    TRAFFIC traffic_type;
    DpiScanResult *result;
} ScanContext;

static RuleMetadata rule_metadata[MAX_PATTERN_SIZE];
static unsigned int rule_count = 0;

static int on_match(
    unsigned int id,
    unsigned long long from,
    unsigned long long to,
    unsigned int match_flags,
    void *context
) {
    (void)from;
    (void)to;
    (void)match_flags;

    ScanContext *scan_context = (ScanContext *)context;
    DpiScanResult *result = scan_context->result;

    if(id >= rule_count) return 0;

    const RuleMetadata *rule = &rule_metadata[id];
    if(rule->traffic_type != scan_context->traffic_type) return 0;

    if(!result->matched ||
       rule->priority < result->priority ||
       (rule->priority == result->priority &&
        rule->action == DROP && result->action != DROP)) {
        result->matched = true;
        result->rule_id = id;
        result->priority = rule->priority;
        result->action = rule->action;
    }

    return 0;
}


bool dpi_engine_init(Pattern *patterns, int pattern_sz) {
    hs_compile_error_t *compile_err = NULL;

    for(int i = 0; i < pattern_sz; i++) {
        regexs[i] = patterns[i].regex;
        flags[i] = HS_FLAG_CASELESS | HS_FLAG_DOTALL;
        ids[i] = i;
        rule_metadata[i].traffic_type = patterns[i].traffic_type;
        rule_metadata[i].priority = patterns[i].priority;
        rule_metadata[i].action = patterns[i].action;
    }

    rule_count = (unsigned int)pattern_sz;

    hs_error_t err = hs_compile_multi(
        regexs,
        flags,
        ids,
        pattern_sz,
        HS_MODE_BLOCK,
        NULL,
        &db,
        &compile_err
    );

    if (err != HS_SUCCESS) {
        if(compile_err != NULL) {
            printf("Hyperscan compile error: %s\n", compile_err->message);
            hs_free_compile_error(compile_err);
        }
        return false;
    }

    err = hs_alloc_scratch(
        db, &scratch
    );

    if (err != HS_SUCCESS) {
        hs_free_database(db);
        db = NULL;
        return false;
    }

    return true;
}

bool dpi_engine_clone_scratch(hs_scratch_t **clone_scratch) {
    if(scratch == NULL || clone_scratch == NULL) {
        return false; 
    }

    hs_error_t err = hs_clone_scratch(scratch, clone_scratch);

    if(err != HS_SUCCESS) {
        return false;
    }

    return true;
}

bool dpi_engine_scan(
    TRAFFIC traffic_type,
    const char *data,
    size_t data_len,
    hs_scratch_t *worker_scratch,
    DpiScanResult *result
) {
    result->matched = false;
    result->rule_id = UINT_MAX;
    result->priority = UINT_MAX;
    result->action = FORWARD;

    ScanContext context = {
        .traffic_type = traffic_type,
        .result = result
    };

    hs_error_t err = hs_scan(
        db,
        data,
        (unsigned int)data_len,
        0,
        worker_scratch,
        on_match,
        &context
    );

    return err == HS_SUCCESS;
}

void dpi_engine_destroy(void) {
    hs_free_scratch(scratch);
    scratch = NULL;
    hs_free_database(db);
    db = NULL;
    rule_count = 0;
}
