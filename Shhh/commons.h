#pragma once
#include <ntddk.h>
#include "ioctl.h"

#define LOG_INFO(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, \
               "[shhh] INFO  : " fmt "\n", ##__VA_ARGS__)
#define LOG_WARN(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL, \
               "[shhh] WARN  : " fmt "\n", ##__VA_ARGS__)
#define LOG_ERR(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, \
               "[shhh] ERROR : " fmt "\n", ##__VA_ARGS__)

#define LOG_AND_RETURN(status, fmt, ...) do { \
    LOG_ERR(fmt, ##__VA_ARGS__); \
    return (status); \
} while (0)

typedef struct _MODULE_RANGE {
    PVOID Base;
    ULONG Size;
} MODULE_RANGE;

typedef struct _EX_CALLBACK_ROUTINE_BLOCK {
    ULONG_PTR RundownProtect;
    PVOID     Function;
} EX_CALLBACK_ROUTINE_BLOCK, * PEX_CALLBACK_ROUTINE_BLOCK;

#define NOTIFY_ROUTINE_COUNT 64
#define STOLEN_BYTES         15
#define ABS_JMP_SIZE         14
