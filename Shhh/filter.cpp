#include "filter.h"
#include <ntstrsafe.h>

static WCHAR      g_Filters[MAX_FILTERS][MAX_PROCESS_NAME_LEN];
static ULONG      g_FilterCount = 0;
static FAST_MUTEX g_FilterLock;

VOID FilterInit(VOID)
{
    ExInitializeFastMutex(&g_FilterLock);
    g_FilterCount = 0;
}

NTSTATUS AddTarget(_In_ PCWSTR processName)
{
    NTSTATUS status = STATUS_SUCCESS;
    ExAcquireFastMutex(&g_FilterLock);

    for (ULONG f = 0; f < g_FilterCount; f++) {
        if (_wcsicmp(g_Filters[f], processName) == 0) {
            LOG_INFO("AddTarget: %ws already present", processName);
            goto done;
        }
    }
    if (g_FilterCount >= MAX_FILTERS) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto done;
    }
    RtlStringCbCopyW(g_Filters[g_FilterCount], sizeof(g_Filters[0]), processName);
    MemoryBarrier();
    g_FilterCount++;
    LOG_INFO("AddTarget: %ws (%u total)", processName, g_FilterCount);
done:
    ExReleaseFastMutex(&g_FilterLock);
    return status;
}

NTSTATUS RemoveTarget(_In_ PCWSTR processName)
{
    NTSTATUS status = STATUS_NOT_FOUND;
    ExAcquireFastMutex(&g_FilterLock);

    for (ULONG f = 0; f < g_FilterCount; f++) {
        if (_wcsicmp(g_Filters[f], processName) == 0) {
            for (ULONG g = f; g < g_FilterCount - 1; g++) {
                RtlCopyMemory(g_Filters[g], g_Filters[g + 1], sizeof(g_Filters[0]));
            }
            g_FilterCount--;
            status = STATUS_SUCCESS;
            LOG_INFO("RemoveTarget: %ws (%u remain)", processName, g_FilterCount);
            break;
        }
    }
    ExReleaseFastMutex(&g_FilterLock);
    return status;
}

VOID ClearAllTargets(VOID)
{
    ExAcquireFastMutex(&g_FilterLock);
    g_FilterCount = 0;
    ExReleaseFastMutex(&g_FilterLock);
}

BOOLEAN ImageNameIsTargeted(_In_ PUNICODE_STRING imgName)
{
    if (!imgName || !imgName->Buffer) return FALSE;

    ULONG count = g_FilterCount;
    MemoryBarrier();

    for (ULONG f = 0; f < count; f++) {
        UNICODE_STRING t;
        RtlInitUnicodeString(&t, g_Filters[f]);
        if (imgName->Length < t.Length) continue;

        PWCH suffix = (PWCH)((PUCHAR)imgName->Buffer + imgName->Length - t.Length);
        UNICODE_STRING tail = { t.Length, t.Length, suffix };
        if (RtlEqualUnicodeString(&tail, &t, TRUE)) return TRUE;
    }
    return FALSE;
}

VOID FilterCopySnapshot(wchar_t outNames[MAX_FILTERS][MAX_PROCESS_NAME_LEN],
    ULONG* outCount)
{
    ExAcquireFastMutex(&g_FilterLock);
    *outCount = g_FilterCount;
    RtlZeroMemory(outNames, MAX_FILTERS * MAX_PROCESS_NAME_LEN * sizeof(wchar_t));
    RtlCopyMemory(outNames, g_Filters, g_FilterCount * sizeof(g_Filters[0]));
    ExReleaseFastMutex(&g_FilterLock);
}