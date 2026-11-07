#include "watchdog.h"

static HANDLE readHandle(const wchar_t** argument) {
    ULONG_PTR value = 0;
    while (**argument == L' ') ++*argument;
    while (**argument >= L'0' && **argument <= L'9') {
        value = value * 10 + (ULONG_PTR)(**argument - L'0');
        ++*argument;
    }
    return (HANDLE)value;
}

static BOOL lockScope(WatchScope* scope) {
    static STARTUPINFOW startup;
    PROCESS_INFORMATION child;
    startup.cb = sizeof(startup);
    if (!CreateProcessW(scope->helper, scope->command, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &startup, &child)) return FALSE;
    CloseHandle(child.hThread);
    DWORD result = 1;
    if (WaitForSingleObject(child.hProcess, 15000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(child.hProcess, &result);
    } else {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, 3000);
    }
    CloseHandle(child.hProcess);
    return result == 0;
}

static void report(const WatchState* state, BOOL locked) {
    const char good[] = "External watchdog reapplied both WFP locks and stopped the session.\r\n";
    const char bad[] = "External watchdog stopped the session; WFP lock could not be confirmed.\r\n";
    HANDLE log = CreateFileW(state->log, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) return;
    DWORD written;
    WriteFile(log, locked ? good : bad, locked ? sizeof(good) - 1 : sizeof(bad) - 1, &written, NULL);
    CloseHandle(log);
}

void watchdogEntry(void) {
    const wchar_t* arguments = GetCommandLineW();
    if (*arguments++ != L'"') ExitProcess(2);
    while (*arguments && *arguments != L'"') ++arguments;
    if (!*arguments++) ExitProcess(2);
    const HANDLE parent = readHandle(&arguments);
    const HANDLE mapping = readHandle(&arguments);
    if (!parent || !mapping || *arguments) ExitProcess(2);
    WatchState* state = (WatchState*)MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(WatchState));
    if (!state) ExitProcess(2);
    for (;;) {
        const DWORD wait = WaitForSingleObject(parent, 250);
        const LONG phase = InterlockedCompareExchange(&state->phase, 0, 0);
        if (phase == WATCH_CLEAN) ExitProcess(0);
        if (wait == WAIT_OBJECT_0) break;
        if (wait != WAIT_TIMEOUT) ExitProcess(2);
        const ULONGLONG last = (ULONGLONG)InterlockedCompareExchange64(&state->progress, 0, 0);
        const ULONGLONG current = GetTickCount64();
        /* Only STARTUP gets a long grace period. The manager transitions to ACTIVE
           before the first WFP unlock, so ACTIVE and CLOSING are always protected
           by the short failover deadline. */
        const ULONGLONG staleAfter = phase == WATCH_STARTUP ? 90000u : 8000u;
        if (current < last || current - last < staleAfter) continue;
        if (InterlockedCompareExchange(&state->phase, WATCH_RECOVERY, phase) != phase) continue;
        break;
    }
    /* Fail closed in the required order: reapply both network locks first;
       only then terminate the manager, whose job handles own protected clients. */
    const BOOL claudeLocked = lockScope(&state->scope[0]);
    const BOOL kiroLocked = lockScope(&state->scope[1]);
    TerminateProcess(parent, 3);
    WaitForSingleObject(parent, 5000);
    report(state, claudeLocked && kiroLocked);
    ExitProcess(claudeLocked && kiroLocked ? 0 : 3);
}
