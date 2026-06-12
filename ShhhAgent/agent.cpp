#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include "ioctl.h"

static HANDLE OpenDriver(void)
{
    HANDLE h = CreateFileW(SHHH_USERMODE_PATH, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        fwprintf(stderr, L"CreateFile(%s) failed: %lu\n",
            SHHH_USERMODE_PATH, GetLastError());
    return h;
}

static int CmdOwner(HANDLE h, DWORD code, const wchar_t* name)
{
    SHHH_OWNER o = { 0 };
    if (WideCharToMultiByte(CP_UTF8, 0, name, -1,
        o.Name, MAX_OWNER_NAME_LEN, NULL, NULL) == 0) {
        fwprintf(stderr, L"name conversion failed: %lu\n", GetLastError());
        return 1;
    }
    DWORD ret;
    if (!DeviceIoControl(h, code, &o, sizeof(o), NULL, 0, &ret, NULL)) {
        fwprintf(stderr, L"DeviceIoControl failed: %lu\n", GetLastError());
        return 1;
    }
    wprintf(L"OK\n");
    return 0;
}

static int CmdTarget(HANDLE h, DWORD code, const wchar_t* name)
{
    SHHH_TARGET t = { 0 };
    wcscpy_s(t.Name, MAX_PROCESS_NAME_LEN, name);
    DWORD ret;
    if (!DeviceIoControl(h, code, &t, sizeof(t), NULL, 0, &ret, NULL)) {
        fwprintf(stderr, L"DeviceIoControl failed: %lu\n", GetLastError());
        return 1;
    }
    wprintf(L"OK\n");
    return 0;
}

static int CmdList(HANDLE h)
{
    SHHH_STATUS s = { 0 };
    DWORD ret;
    if (!DeviceIoControl(h, IOCTL_SHHH_LIST, NULL, 0,
        &s, sizeof(s), &ret, NULL)) {
        fwprintf(stderr, L"DeviceIoControl(LIST) failed: %lu\n", GetLastError());
        return 1;
    }

    wprintf(L"Hooked drivers (%lu):\n", s.OwnerCount);
    for (DWORD i = 0; i < s.OwnerCount; i++)
        wprintf(L"  %hs\n", s.Owners[i]);

    wprintf(L"Protected processes (%lu):\n", s.TargetCount);
    for (DWORD i = 0; i < s.TargetCount; i++)
        wprintf(L"  %s\n", s.Targets[i]);
    return 0;
}

static int CmdClear(HANDLE h)
{
    DWORD ret;
    if (!DeviceIoControl(h, IOCTL_SHHH_CLEAR_ALL, NULL, 0, NULL, 0, &ret, NULL)) {
        fwprintf(stderr, L"DeviceIoControl(CLEAR_ALL) failed: %lu\n", GetLastError());
        return 1;
    }
    wprintf(L"cleared\n");
    return 0;
}

static void Usage(const wchar_t* prog)
{
    fwprintf(stderr,
        L"usage:\n"
        L"  %s hook    <driver.sys>     -- start hooking a driver's notify\n"
        L"  %s unhook  <driver.sys>     -- stop hooking it\n"
        L"  %s protect <process.exe>    -- add process to global filter list\n"
        L"  %s unprot  <process.exe>    -- remove process from filter list\n"
        L"  %s list                     -- show current state\n"
        L"  %s clear                    -- clear all hooks + filters\n",
        prog, prog, prog, prog, prog, prog);
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) { Usage(argv[0]); return 1; }

    HANDLE h = OpenDriver();
    if (h == INVALID_HANDLE_VALUE) return 2;

    int rc = 1;
    if (_wcsicmp(argv[1], L"hook") == 0 && argc == 3) rc = CmdOwner(h, IOCTL_SHHH_ADD_OWNER, argv[2]);
    else if (_wcsicmp(argv[1], L"unhook") == 0 && argc == 3) rc = CmdOwner(h, IOCTL_SHHH_REMOVE_OWNER, argv[2]);
    else if (_wcsicmp(argv[1], L"protect") == 0 && argc == 3) rc = CmdTarget(h, IOCTL_SHHH_ADD_TARGET, argv[2]);
    else if (_wcsicmp(argv[1], L"unprot") == 0 && argc == 3) rc = CmdTarget(h, IOCTL_SHHH_REMOVE_TARGET, argv[2]);
    else if (_wcsicmp(argv[1], L"list") == 0 && argc == 2) rc = CmdList(h);
    else if (_wcsicmp(argv[1], L"clear") == 0 && argc == 2) rc = CmdClear(h);
    else Usage(argv[0]);

    CloseHandle(h);
    return rc;
}