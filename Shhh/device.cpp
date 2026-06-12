#include "device.h"
#include "commons.h"
#include "hook.h"
#include "filter.h"

static PDEVICE_OBJECT g_DeviceObject = NULL;

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT obj, PIRP irp)
{
    UNREFERENCED_PARAMETER(obj);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchControl(PDEVICE_OBJECT obj, PIRP irp)
{
    UNREFERENCED_PARAMETER(obj);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;

    switch (code) {
    case IOCTL_SHHH_ADD_OWNER:
    case IOCTL_SHHH_REMOVE_OWNER: {
        if (inLen < sizeof(SHHH_OWNER)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        SHHH_OWNER* o = (SHHH_OWNER*)buf;
        o->Name[MAX_OWNER_NAME_LEN - 1] = '\0';
        status = (code == IOCTL_SHHH_ADD_OWNER) ? AddOwner(o->Name) : RemoveOwner(o->Name);
        break;
    }
    case IOCTL_SHHH_ADD_TARGET:
    case IOCTL_SHHH_REMOVE_TARGET: {
        if (inLen < sizeof(SHHH_TARGET)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        SHHH_TARGET* t = (SHHH_TARGET*)buf;
        t->Name[MAX_PROCESS_NAME_LEN - 1] = L'\0';
        status = (code == IOCTL_SHHH_ADD_TARGET) ? AddTarget(t->Name) : RemoveTarget(t->Name);
        break;
    }
    case IOCTL_SHHH_CLEAR_ALL:
        RemoveAllOwners();
        ClearAllTargets();
        status = STATUS_SUCCESS;
        break;
    case IOCTL_SHHH_LIST: {
        if (outLen < sizeof(SHHH_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            info = sizeof(SHHH_STATUS);
            break;
        }
        SHHH_STATUS* s = (SHHH_STATUS*)buf;
        RtlZeroMemory(s, sizeof(*s));
        HookCopyOwnerList(s->Owners, &s->OwnerCount);
        FilterCopySnapshot(s->Targets, &s->TargetCount);
        info = sizeof(SHHH_STATUS);
        status = STATUS_SUCCESS;
        break;
    }
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS DeviceInit(_In_ PDRIVER_OBJECT driver)
{
    UNICODE_STRING devName, dosName;
    RtlInitUnicodeString(&devName, SHHH_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, SHHH_DOSDEVICE_NAME);

    NTSTATUS status = IoCreateDevice(driver, 0, &devName, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return status;
    }

    driver->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchControl;
    return STATUS_SUCCESS;
}

VOID DeviceTeardown(VOID)
{
    UNICODE_STRING dosName;
    RtlInitUnicodeString(&dosName, SHHH_DOSDEVICE_NAME);
    IoDeleteSymbolicLink(&dosName);
    if (g_DeviceObject) { IoDeleteDevice(g_DeviceObject); g_DeviceObject = NULL; }
}