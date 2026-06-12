#include "hook.h"
#include "modules.h"
#include "patch.h"
#include "filter.h"
#include <ntstrsafe.h>

typedef struct _HOOK_ENTRY {
    BOOLEAN  Installed;
    ULONG    Index;
    CHAR     OwnerModule[MAX_OWNER_NAME_LEN];
    PVOID    TargetFunction;
    UCHAR    OriginalBytes[STOLEN_BYTES];
    PVOID    Trampoline;
} HOOK_ENTRY;

static HOOK_ENTRY g_Hooks[MAX_HOOKS] = { 0 };
static FAST_MUTEX g_HookLock;
static PVOID* g_NotifyArray = NULL;

static VOID GenericHook(ULONG idx, PEPROCESS p, HANDLE pid, PPS_CREATE_NOTIFY_INFO ci);

#define DEFINE_STUB(N) \
    static VOID NTAPI HookStub##N(PEPROCESS p, HANDLE pid, PPS_CREATE_NOTIFY_INFO ci) \
    { GenericHook(N, p, pid, ci); }

DEFINE_STUB(0)  DEFINE_STUB(1)  DEFINE_STUB(2)  DEFINE_STUB(3)
DEFINE_STUB(4)  DEFINE_STUB(5)  DEFINE_STUB(6)  DEFINE_STUB(7)
DEFINE_STUB(8)  DEFINE_STUB(9)  DEFINE_STUB(10) DEFINE_STUB(11)
DEFINE_STUB(12) DEFINE_STUB(13) DEFINE_STUB(14) DEFINE_STUB(15)

static PVOID g_HookFns[MAX_HOOKS] = {
    HookStub0,  HookStub1,  HookStub2,  HookStub3,
    HookStub4,  HookStub5,  HookStub6,  HookStub7,
    HookStub8,  HookStub9,  HookStub10, HookStub11,
    HookStub12, HookStub13, HookStub14, HookStub15
};

static VOID GenericHook(ULONG idx, PEPROCESS p, HANDLE pid, PPS_CREATE_NOTIFY_INFO ci)
{
    HOOK_ENTRY* hook = &g_Hooks[idx];

    if (ci && ci->ImageFileName) {
        UNICODE_STRING* imgName = (UNICODE_STRING*)ci->ImageFileName;
        if (ImageNameIsTargeted(imgName)) {
            LOG_INFO("HOOK[%u/%s]: swallow pid=%llu (%wZ)",
                idx, hook->OwnerModule, (ULONG64)pid, imgName);
            return;
        }
    }

    ((VOID(NTAPI*)(PEPROCESS, HANDLE, PPS_CREATE_NOTIFY_INFO))
        hook->Trampoline)(p, pid, ci);
}

static HOOK_ENTRY* FindHookByOwner_NoLock(PCSTR ownerModule)
{
    for (ULONG i = 0; i < MAX_HOOKS; i++) {
        if (g_Hooks[i].Installed &&
            _stricmp(g_Hooks[i].OwnerModule, ownerModule) == 0)
            return &g_Hooks[i];
    }
    return NULL;
}

static HOOK_ENTRY* AllocateHookSlot_NoLock(VOID)
{
    for (ULONG i = 0; i < MAX_HOOKS; i++) {
        if (!g_Hooks[i].Installed) {
            RtlZeroMemory(&g_Hooks[i], sizeof(g_Hooks[i]));
            g_Hooks[i].Index = i;
            return &g_Hooks[i];
        }
    }
    return NULL;
}

static PVOID FindNotifyFunctionByOwner(PVOID* array, PCSTR ownerModule)
{
    for (ULONG i = 0; i < NOTIFY_ROUTINE_COUNT; i++) {
        ULONG_PTR rawSlot = (ULONG_PTR)array[i];
        if (rawSlot == 0) continue;
        PEX_CALLBACK_ROUTINE_BLOCK block =
            (PEX_CALLBACK_ROUTINE_BLOCK)(rawSlot & ~0xFULL);
        PVOID fn = NULL;
        __try { fn = block->Function; }
        __except (EXCEPTION_EXECUTE_HANDLER) { continue; }
        if (!fn) continue;

        CHAR name[MAX_OWNER_NAME_LEN] = "";
        FindModuleByAddress(fn, name, sizeof(name));
        if (_stricmp(name, ownerModule) == 0) return fn;
    }
    return NULL;
}

static NTSTATUS InstallHook_NoLock(HOOK_ENTRY* hook, PVOID target)
{
    LOG_INFO("InstallHook[%u]: %s @ %p", hook->Index, hook->OwnerModule, target);

    ULONG trampSize = STOLEN_BYTES + ABS_JMP_SIZE;
    PUCHAR tramp = (PUCHAR)ExAllocatePool2(
        POOL_FLAG_NON_PAGED_EXECUTE, trampSize, 'mrTH');
    if (!tramp) return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(tramp, target, STOLEN_BYTES);
    PUCHAR jmpBack = tramp + STOLEN_BYTES;
    jmpBack[0] = 0xFF; jmpBack[1] = 0x25;
    *(ULONG*)(jmpBack + 2) = 0;
    *(PVOID*)(jmpBack + 6) = (PUCHAR)target + STOLEN_BYTES;

    RtlCopyMemory(hook->OriginalBytes, target, STOLEN_BYTES);

    UCHAR jmpToHook[ABS_JMP_SIZE];
    jmpToHook[0] = 0xFF; jmpToHook[1] = 0x25;
    *(ULONG*)(jmpToHook + 2) = 0;
    *(PVOID*)(jmpToHook + 6) = g_HookFns[hook->Index];

    NTSTATUS status = PatchReadOnlyMemory(target, jmpToHook, ABS_JMP_SIZE);
    if (!NT_SUCCESS(status)) { ExFreePool(tramp); return status; }

    hook->TargetFunction = target;
    hook->Trampoline = tramp;
    hook->Installed = TRUE;
    LOG_INFO("hook[%u] installed: tramp=%p", hook->Index, tramp);
    return STATUS_SUCCESS;
}

static VOID UninstallHook_NoLock(HOOK_ENTRY* hook)
{
    if (!hook->Installed) return;
    LOG_INFO("UninstallHook[%u]: %s", hook->Index, hook->OwnerModule);

    NTSTATUS status = PatchReadOnlyMemory(
        hook->TargetFunction, hook->OriginalBytes, STOLEN_BYTES);
    if (!NT_SUCCESS(status)) {
        LOG_ERR("CRITICAL: restore failed 0x%08X — keeping hook installed", status);
        return;
    }

    // Race mitigation: let any in-flight hook execution complete before free.
    LARGE_INTEGER delay; delay.QuadPart = -100LL * 10000;   // -100ms
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    if (hook->Trampoline) { ExFreePool(hook->Trampoline); hook->Trampoline = NULL; }
    hook->Installed = FALSE;
    LOG_INFO("hook[%u] removed", hook->Index);
}

VOID HookInit(_In_ PVOID* notifyArray)
{
    ExInitializeFastMutex(&g_HookLock);
    g_NotifyArray = notifyArray;
    for (ULONG i = 0; i < MAX_HOOKS; i++) g_Hooks[i].Index = i;
}

NTSTATUS AddOwner(_In_ PCSTR ownerModule)
{
    NTSTATUS status = STATUS_SUCCESS;
    ExAcquireFastMutex(&g_HookLock);

    if (FindHookByOwner_NoLock(ownerModule)) {
        LOG_INFO("AddOwner: %s already hooked", ownerModule);
        goto done;
    }

    PVOID target = FindNotifyFunctionByOwner(g_NotifyArray, ownerModule);
    if (!target) {
        LOG_WARN("AddOwner: no notify routine owned by %s", ownerModule);
        status = STATUS_NOT_FOUND;
        goto done;
    }

    HOOK_ENTRY* hook = AllocateHookSlot_NoLock();
    if (!hook) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }

    RtlStringCbCopyA(hook->OwnerModule, sizeof(hook->OwnerModule), ownerModule);
    status = InstallHook_NoLock(hook, target);
    if (!NT_SUCCESS(status)) hook->Installed = FALSE;

done:
    ExReleaseFastMutex(&g_HookLock);
    return status;
}

NTSTATUS RemoveOwner(_In_ PCSTR ownerModule)
{
    NTSTATUS status = STATUS_NOT_FOUND;
    ExAcquireFastMutex(&g_HookLock);
    HOOK_ENTRY* hook = FindHookByOwner_NoLock(ownerModule);
    if (hook) { UninstallHook_NoLock(hook); status = STATUS_SUCCESS; }
    ExReleaseFastMutex(&g_HookLock);
    return status;
}

VOID RemoveAllOwners(VOID)
{
    ExAcquireFastMutex(&g_HookLock);
    for (ULONG i = 0; i < MAX_HOOKS; i++)
        if (g_Hooks[i].Installed) UninstallHook_NoLock(&g_Hooks[i]);
    ExReleaseFastMutex(&g_HookLock);
}

VOID HookCopyOwnerList(char outNames[MAX_HOOKS][MAX_OWNER_NAME_LEN], ULONG* outCount)
{
    ExAcquireFastMutex(&g_HookLock);
    ULONG c = 0;
    RtlZeroMemory(outNames, MAX_HOOKS * MAX_OWNER_NAME_LEN);
    for (ULONG i = 0; i < MAX_HOOKS; i++) {
        if (g_Hooks[i].Installed) {
            RtlStringCbCopyA(outNames[c], MAX_OWNER_NAME_LEN, g_Hooks[i].OwnerModule);
            c++;
        }
    }
    *outCount = c;
    ExReleaseFastMutex(&g_HookLock);
}