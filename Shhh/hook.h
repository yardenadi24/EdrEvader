#pragma once
#include "commons.h"

VOID HookInit(_In_ PVOID* notifyArray);
NTSTATUS AddOwner(_In_ PCSTR ownerModule);
NTSTATUS RemoveOwner(_In_ PCSTR ownerModule);
VOID RemoveAllOwners(VOID);

VOID HookCopyOwnerList(_Out_writes_(MAX_HOOKS)
    char outNames[MAX_HOOKS][MAX_OWNER_NAME_LEN],
    _Out_ ULONG* outCount);