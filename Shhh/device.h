#pragma once
#include <ntddk.h>

NTSTATUS DeviceInit(_In_ PDRIVER_OBJECT driver);
VOID     DeviceTeardown(VOID);