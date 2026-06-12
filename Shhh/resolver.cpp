#include "resolver.h"
#include "modules.h"
#include "commons.h"

static PVOID FollowToInternalWorker(PUCHAR wrapper)
{
    for (ULONG i = 0; i < 0x20; i++) {
        UCHAR op = wrapper[i];
        if (op == 0xE8 || op == 0xE9) {
            LONG disp = *(LONG*)(wrapper + i + 1);
            return wrapper + i + 5 + disp;
        }
    }
    return NULL;
}

static PVOID FindArrayAddressInFunction(PUCHAR func, ULONG searchLen, MODULE_RANGE ntoskrnl)
{
    if (searchLen < 7) return NULL;
    for (ULONG i = 0; i + 7 <= searchLen; i++) {
        UCHAR rex = func[i], op = func[i + 1], modrm = func[i + 2];
        if (rex != 0x48 && rex != 0x4C) continue;
        if (op != 0x8D) continue;
        if ((modrm & 0xC7) != 0x05) continue;

        LONG disp = *(LONG*)(func + i + 3);
        PUCHAR target = func + i + 7 + disp;
        if ((ULONG_PTR)target >= (ULONG_PTR)ntoskrnl.Base &&
            (ULONG_PTR)target < (ULONG_PTR)ntoskrnl.Base + ntoskrnl.Size)
            return target;
    }
    return NULL;
}

PVOID* ResolveNotifyRoutineArray(VOID)
{
    MODULE_RANGE ntoskrnl;
    NTSTATUS status = FindModuleByBaseName("ntoskrnl.exe", &ntoskrnl);
    if (!NT_SUCCESS(status)) { LOG_ERR("ntoskrnl lookup failed: 0x%08X", status); return NULL; }
    LOG_INFO("ntoskrnl: base=%p size=0x%X", ntoskrnl.Base, ntoskrnl.Size);

    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"PsSetCreateProcessNotifyRoutineEx");
    PUCHAR wrapper = (PUCHAR)MmGetSystemRoutineAddress(&name);
    if (!wrapper) { LOG_ERR("wrapper not found"); return NULL; }

    PUCHAR pspSet = (PUCHAR)FollowToInternalWorker(wrapper);
    if (!pspSet) { LOG_ERR("could not follow wrapper"); return NULL; }

    PVOID array = FindArrayAddressInFunction(pspSet, 0x200, ntoskrnl);
    if (!array) { LOG_ERR("array not found"); return NULL; }

    LOG_INFO("PspCreateProcessNotifyRoutine @ %p", array);
    return (PVOID*)array;
}