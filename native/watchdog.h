#pragma once

#include <windows.h>

enum WatchPhase {
    WATCH_STARTUP,
    WATCH_ACTIVE,
    WATCH_CLOSING,
    WATCH_CLEAN,
    WATCH_RECOVERY
};

typedef struct WatchScope {
    wchar_t helper[2048];
    wchar_t command[4096];
} WatchScope;

typedef struct WatchState {
    DECLSPEC_ALIGN(8) volatile LONG64 progress;
    volatile LONG phase;
    wchar_t log[2048];
    WatchScope scope[2];
} WatchState;
