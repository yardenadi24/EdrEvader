#pragma once
#include "commons.h"
#include "resolver.h"
#include "hook.h"
#include "filter.h"
#include "device.h"
#include <aux_klib.h>

static VOID DriverUnload(_In_ PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    LOG_INFO("DriverUnload");
    RemoveAllOwners();
    ClearAllTargets();
    DeviceTeardown();
}

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT pDriverObject,
    _In_ PUNICODE_STRING pRegistryPath)
{
    UNREFERENCED_PARAMETER(pRegistryPath);
    LOG_INFO("==============================================================");
    LOG_INFO("Shhh DriverEntry");
    LOG_INFO("==============================================================");

    pDriverObject->DriverUnload = DriverUnload;

    NTSTATUS status = AuxKlibInitialize();
    if (!NT_SUCCESS(status))
        LOG_AND_RETURN(status, "AuxKlibInitialize failed: 0x%08X", status);

    PVOID* array = ResolveNotifyRoutineArray();
    if (!array) LOG_AND_RETURN(STATUS_NOT_FOUND, "ResolveNotifyRoutineArray failed");

    FilterInit();
    HookInit(array);

    status = DeviceInit(pDriverObject);
    if (!NT_SUCCESS(status))
        LOG_AND_RETURN(status, "DeviceInit failed: 0x%08X", status);

    LOG_INFO("Shhh ready on \\\\.\\Shhh");
    return STATUS_SUCCESS;
}