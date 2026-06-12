#pragma once
#include <ntddk.h>

NTSTATUS PatchReadOnlyMemory(_In_ PVOID target, _In_ const VOID* source, _In_ SIZE_T size);