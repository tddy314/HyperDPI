#ifndef PATTERN_H
#define PATTERN_H


#define MAX_REGEX_SIZE 100
#define MAX_FILTER_NAME_SIZE 64
#define MAX_FILTER_GROUP_SIZE 64

typedef enum{
    HTTP,
    HTTPS
} TRAFFIC;

typedef enum {
    DROP,
    FORWARD
} ACTION;

typedef struct {
    TRAFFIC traffic_type;
    char filter_name[MAX_FILTER_NAME_SIZE];
    char filter_group[MAX_FILTER_GROUP_SIZE];
    char regex[MAX_REGEX_SIZE];
    ACTION action;
    unsigned int priority;
} Pattern;

#endif
