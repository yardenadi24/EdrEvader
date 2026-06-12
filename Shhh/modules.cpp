#include "modules.h"
#include <aux_klib.h>
#include <ntstrsafe.h>

NTSTATUS FindModuleByBaseName(_In_ PCSTR basename, _Out_ MODULE_RANGE* out)
{
    ULONG bufferSize = 0;
    out->Base = NULL; out->Size = 0;

    AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    if (bufferSize == 0) return STATUS_NOT_FOUND;

    PAUX_MODULE_EXTENDED_INFO modules = (PAUX_MODULE_EXTENDED_INFO)
        ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, 'lduM');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    NTSTATUS status = AuxKlibQueryModuleInformation(
        &bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), modules);
    if (!NT_SUCCESS(status)) { ExFreePool(modules); return status; }

    status = STATUS_NOT_FOUND;
    ULONG count = bufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
    for (ULONG i = 0; i < count; i++) {
        PCSTR name = (PCSTR)modules[i].FullPathName + modules[i].FileNameOffset;
        if (_stricmp(name, basename) == 0) {
            out->Base = modules[i].BasicInfo.ImageBase;
            out->Size = modules[i].ImageSize;
            status = STATUS_SUCCESS;
            break;
        }
    }
    ExFreePool(modules);
    return status;
}

NTSTATUS FindModuleByAddress(_In_ PVOID address, _Out_ PCHAR outName, _In_ ULONG outNameSize)
{
    if (outNameSize > 0) outName[0] = '\0';

    ULONG bufferSize = 0;
    AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    if (bufferSize == 0) return STATUS_NOT_FOUND;

    PAUX_MODULE_EXTENDED_INFO modules = (PAUX_MODULE_EXTENDED_INFO)
        ExAllocatePool2(POOL_FLAG_NON_PAGED, bufferSize, 'lduM');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    NTSTATUS status = AuxKlibQueryModuleInformation(
        &bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), modules);
    if (!NT_SUCCESS(status)) { ExFreePool(modules); return status; }

    status = STATUS_NOT_FOUND;
    ULONG count = bufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
    for (ULONG i = 0; i < count; i++) {
        ULONG_PTR base = (ULONG_PTR)modules[i].BasicInfo.ImageBase;
        ULONG_PTR end = base + modules[i].ImageSize;
        if ((ULONG_PTR)address >= base && (ULONG_PTR)address < end) {
            PCSTR src = (PCSTR)modules[i].FullPathName + modules[i].FileNameOffset;
            RtlStringCbCopyA(outName, outNameSize, src);
            status = STATUS_SUCCESS;
            break;
        }
    }
    ExFreePool(modules);
    return status;
}