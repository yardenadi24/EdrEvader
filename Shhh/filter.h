#pragma once
#include "commons.h"

VOID FilterInit(VOID);
NTSTATUS AddTarget(_In_ PCWSTR processName);
NTSTATUS RemoveTarget(_In_ PCWSTR processName);
VOID ClearAllTargets(VOID);

BOOLEAN ImageNameIsTargeted(_In_ PUNICODE_STRING imgName);

VOID FilterCopySnapshot(_Out_writes_(MAX_FILTERS)
    wchar_t outNames[MAX_FILTERS][MAX_PROCESS_NAME_LEN],
    _Out_ ULONG* outCount);