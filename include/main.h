#ifndef MAIN_H
#define MAIN_H

#include <stdbool.h>

#define MAX_PATTERN_LINE 1000
#define MAX_PATTERN_SIZE 10000

bool parse_worker_count(int argc, char **argv);
bool init_dpdk(int argc, char **argv);
bool init_database(void);
bool init_threads(void);

#endif
