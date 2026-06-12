#pragma once
#include "commons.h"

NTSTATUS FindModuleByBaseName(_In_ PCSTR basename, _Out_ MODULE_RANGE* out);
NTSTATUS FindModuleByAddress(_In_ PVOID address, _Out_ PCHAR outName, _In_ ULONG outNameSize);