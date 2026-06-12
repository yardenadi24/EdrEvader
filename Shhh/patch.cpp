#include "patch.h"
#include "commons.h"

NTSTATUS PatchReadOnlyMemory(_In_ PVOID target, _In_ const VOID* source, _In_ SIZE_T size)
{
    PMDL mdl = IoAllocateMdl(target, (ULONG)size, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    MmBuildMdlForNonPagedPool(mdl);

    PVOID mapping = MmMapLockedPagesSpecifyCache(
        mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);
    if (!mapping) { IoFreeMdl(mdl); return STATUS_INSUFFICIENT_RESOURCES; }

    NTSTATUS status = MmProtectMdlSystemAddress(mdl, PAGE_EXECUTE_READWRITE);
    if (!NT_SUCCESS(status)) {
        LOG_ERR("MmProtectMdlSystemAddress failed: 0x%08X", status);
        MmUnmapLockedPages(mapping, mdl);
        IoFreeMdl(mdl);
        return status;
    }

    RtlCopyMemory(mapping, source, size);

    MmUnmapLockedPages(mapping, mdl);
    IoFreeMdl(mdl);
    return STATUS_SUCCESS;
}