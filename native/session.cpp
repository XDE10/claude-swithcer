#include "guard.hpp"
#include "watchdog.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <atomic>
#include <chrono>
#include <future>
#include <iostream>
#include <mutex>
#include <thread>

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Tick = std::chrono::milliseconds;

static auto now() { return std::chrono::duration_cast<Tick>(Clock::now().time_since_epoch()).count(); }

struct Log {
    std::ofstream file;
    std::mutex mutex;
    explicit Log(const fs::path& path) : file(path, std::ios::app) {}
    void write(const std::string& message) {
        std::lock_guard lock(mutex);
        SYSTEMTIME time{};
        GetLocalTime(&time);
        char stamp[32];
        std::snprintf(stamp, sizeof(stamp), "%04u-%02u-%02u %02u:%02u:%02u", time.wYear,
            time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond);
        file << stamp << " " << message << std::endl;
    }
};

struct Socket {
    SOCKET value;
    explicit Socket(SOCKET s = INVALID_SOCKET) : value(s) {}
    ~Socket() { if (value != INVALID_SOCKET) closesocket(value); }
    Socket(const Socket&) = delete;
};

static sockaddr_in loopback(unsigned short port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
}

static bool nonblocking(SOCKET socket, bool enabled) {
    u_long value = enabled;
    return ioctlsocket(socket, FIONBIO, &value) == 0;
}

static bool configureStream(SOCKET socket) {
    const DWORD milliseconds = 350;
    return nonblocking(socket, false) && setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO,
        reinterpret_cast<const char*>(&milliseconds), sizeof(milliseconds)) == 0;
}

static bool sendAll(SOCKET socket, const char* bytes, int size) {
    while (size > 0) {
        const int count = send(socket, bytes, size, 0);
        if (count <= 0) return false;
        bytes += count;
        size -= count;
    }
    return true;
}

struct Gate {
    const Settings& settings;
    Log& log;
    std::atomic<long long> controllerAt{0}, egressAt{0};
    std::atomic<bool> failed{false};
    const WatchState* watch = nullptr;
    Socket listener;
    std::vector<std::future<void>> clients;
    std::jthread controllerMonitor, egressMonitor;

    Gate(const Settings& config, Log& sink) : settings(config), log(sink) {}

    bool fresh() const { return now() - controllerAt < 7000 && now() - egressAt < 35000; }
    bool safe() const {
        const LONG phase = watch ? InterlockedCompareExchange(const_cast<volatile LONG*>(&watch->phase), 0, 0)
                                 : static_cast<LONG>(WATCH_STARTUP);
        return !failed && phase < WATCH_CLOSING && fresh();
    }

    void stop(const std::string& reason) {
        if (!failed.exchange(true)) log.write(reason);
    }

    void monitor(std::stop_token token, bool egress) {
        auto& last = egress ? egressAt : controllerAt;
        const std::string stage = egress ? "egress" : "controller";
        const auto check = egress ? verifyEgress : verifyController;
        const auto interval = egress ? 15000 : 1000;
        auto next = last.load() + interval;
        while (!token.stop_requested() && !failed) {
            if (now() < next) {
                std::this_thread::sleep_for(100ms);
                continue;
            }
            try {
                check(settings);
                if (!fresh()) { stop(stage + " lease expired"); break; }
                last = now();
                next = now() + interval;
            } catch (const NetworkError& error) {
                stop(stage + " transport failure " + std::to_string(error.code));
            } catch (...) {
                stop(stage + " policy rejected");
            }
        }
    }

    void verifyStartup() {
        for (int attempt = 0; ; ++attempt) {
            try {
                verifyController(settings);
                controllerAt = now();
                verifyEgress(settings);
                egressAt = now();
                break;
            } catch (const NetworkError&) {
                if (attempt == 1) throw;
                std::this_thread::sleep_for(500ms);
            }
        }
        if (now() - controllerAt >= 3000) {
            verifyController(settings);
            controllerAt = now();
        }
    }

    void start() {
        verifyStartup();
        listener.value = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
        const BOOL exclusive = TRUE;
        const auto address = loopback(17891);
        require(listener.value != INVALID_SOCKET && setsockopt(listener.value, SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == 0 &&
            bind(listener.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            listen(listener.value, 24) == 0 && nonblocking(listener.value, true), "gateway listen failed");
        controllerMonitor = std::jthread([this](auto stop) { monitor(stop, false); });
        egressMonitor = std::jthread([this](auto stop) { monitor(stop, true); });
    }

    void tunnel(Socket& client) {
        if (!configureStream(client.value)) return;
        const auto live = [&] { return safe(); };
        std::string request;
        char buffer[8192];
        const auto deadline = now() + 6000;
        while (request.find("\r\n\r\n") == std::string::npos) {
            if (!live() || now() >= deadline || request.size() >= 16384) return;
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(client.value, &readable);
            timeval timeout{0, 150000};
            const auto ready = select(0, &readable, nullptr, nullptr, &timeout);
            if (ready < 0) return;
            if (!ready) continue;
            const int size = recv(client.value, buffer, sizeof(buffer), 0);
            if (size <= 0) return;
            request.append(buffer, size);
        }
        const auto headers = request.find("\r\n\r\n") + 4;
        if (headers > 16384 || !live()) return;
        const std::string_view head(request.data(), headers);
        if (head.find('\0') != std::string_view::npos || head.find("\n\n") != std::string_view::npos ||
            head.find("\r\r") != std::string_view::npos) return;
        const auto line = head.substr(0, head.find("\r\n"));
        const auto first = line.find(' '), last = line.rfind(' ');
        const auto method = line.substr(0, first);
        if (first == std::string_view::npos || last <= first + 1 ||
            line.find(' ', first + 1) != last ||
            (line.substr(last + 1) != "HTTP/1.1" && line.substr(last + 1) != "HTTP/1.0") ||
            (method != "CONNECT" && method != "GET" && method != "POST" && method != "HEAD" &&
             method != "DELETE" && method != "OPTIONS" && method != "PUT" && method != "PATCH")) return;

        Socket upstream(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
        const auto address = loopback(17892);
        if (upstream.value == INVALID_SOCKET || !nonblocking(upstream.value, true)) return;
        const int connected = connect(upstream.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        if (connected && WSAGetLastError() != WSAEWOULDBLOCK) return;
        if (connected) {
            fd_set writable;
            FD_ZERO(&writable);
            FD_SET(upstream.value, &writable);
            timeval timeout{0, 350000};
            if (select(0, nullptr, &writable, nullptr, &timeout) != 1) return;
        }
        if (!live() || !configureStream(upstream.value) ||
            !sendAll(upstream.value, request.data(), static_cast<int>(request.size()))) return;
        while (live()) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(client.value, &readable);
            FD_SET(upstream.value, &readable);
            timeval timeout{0, 150000};
            const auto ready = select(0, &readable, nullptr, nullptr, &timeout);
            if (ready < 0 || !live()) return;
            for (auto source : {client.value, upstream.value}) {
                if (!FD_ISSET(source, &readable)) continue;
                const int size = recv(source, buffer, sizeof(buffer), 0);
                const auto target = source == client.value ? upstream.value : client.value;
                if (size <= 0 || !live() || !sendAll(target, buffer, size)) return;
            }
        }
    }

    void acceptClients() {
        std::erase_if(clients, [](auto& client) { return client.wait_for(0ms) == std::future_status::ready; });
        const auto socket = accept(listener.value, nullptr, nullptr);
        if (socket == INVALID_SOCKET) return;
        auto stream = std::make_unique<Socket>(socket);
        if (!safe() || clients.size() >= 24) return;
        clients.push_back(std::async(std::launch::async,
            [this, stream = std::move(stream)] { tunnel(*stream); }));
    }

    ~Gate() {
        failed = true;
        controllerMonitor.request_stop();
        egressMonitor.request_stop();
    }
};

static bool samePath(const fs::path& a, const fs::path& b) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

static bool running(const fs::path& executable) {
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    require(snapshot.value != INVALID_HANDLE_VALUE, "cannot enumerate applications");
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    require(Process32FirstW(snapshot.value, &entry), "process snapshot unavailable");
    do {
        if (_wcsicmp(entry.szExeFile, executable.filename().c_str()) != 0) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID));
        wchar_t image[2048];
        DWORD length = static_cast<DWORD>(std::size(image));
        if (process.value && QueryFullProcessImageNameW(process.value, 0, image, &length) &&
            samePath(fs::path(std::wstring_view(image, length)), executable)) return true;
    } while (Process32NextW(snapshot.value, &entry));
    return false;
}

static void requireWin32(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(std::string(message) + " (" + std::to_string(GetLastError()) + ")");
}

static std::vector<unsigned char> tokenInformation(HANDLE token, TOKEN_INFORMATION_CLASS type) {
    DWORD size = 0;
    require(!GetTokenInformation(token, type, nullptr, 0, &size) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && size > 0, "token information size failed");
    std::vector<unsigned char> data(size);
    requireWin32(GetTokenInformation(token, type, data.data(), size, &size),
                 "token information unavailable");
    return data;
}

static void verifyUnelevatedToken(HANDLE token) {
    DWORD size = 0;
    TOKEN_ELEVATION elevation{};
    requireWin32(GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size),
                 "token elevation unavailable");
    require(!elevation.TokenIsElevated, "protected app token remains elevated");

    TOKEN_ELEVATION_TYPE elevationType{};
    requireWin32(GetTokenInformation(token, TokenElevationType, &elevationType,
                                     sizeof(elevationType), &size),
                 "token elevation type unavailable");
    require(elevationType == TokenElevationTypeLimited,
            "protected app token is not the limited interactive token");

    const auto labelData = tokenInformation(token, TokenIntegrityLevel);
    const auto label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(labelData.data());
    require(IsValidSid(label->Label.Sid), "protected app integrity SID invalid");
    const auto subAuthorities = GetSidSubAuthorityCount(label->Label.Sid);
    require(subAuthorities && *subAuthorities > 0, "protected app integrity SID empty");
    const DWORD integrity = *GetSidSubAuthority(label->Label.Sid, *subAuthorities - 1);
    require(integrity < SECURITY_MANDATORY_HIGH_RID, "protected app integrity remains high");

    std::array<unsigned char, SECURITY_MAX_SID_SIZE> administrators{};
    DWORD administratorsSize = static_cast<DWORD>(administrators.size());
    requireWin32(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(),
                                    &administratorsSize),
                 "administrator SID unavailable");
    const auto groupData = tokenInformation(token, TokenGroups);
    const auto groups = reinterpret_cast<const TOKEN_GROUPS*>(groupData.data());
    const bool administrator = std::any_of(groups->Groups, groups->Groups + groups->GroupCount,
        [&](const auto& group) {
            return EqualSid(group.Sid, administrators.data()) &&
                   !(group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY);
        });
    require(!administrator, "protected app token retains administrator membership");

    const auto privilegeData = tokenInformation(token, TokenPrivileges);
    const auto privileges = reinterpret_cast<const TOKEN_PRIVILEGES*>(privilegeData.data());
    constexpr std::array administrativePrivileges{
        L"SeAssignPrimaryTokenPrivilege", L"SeBackupPrivilege", L"SeCreatePagefilePrivilege",
        L"SeCreatePermanentPrivilege", L"SeCreateTokenPrivilege", L"SeDebugPrivilege",
        L"SeEnableDelegationPrivilege", L"SeImpersonatePrivilege", L"SeIncreaseBasePriorityPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeLoadDriverPrivilege", L"SeLockMemoryPrivilege",
        L"SeManageVolumePrivilege", L"SeProfileSingleProcessPrivilege", L"SeRelabelPrivilege",
        L"SeRemoteShutdownPrivilege", L"SeRestorePrivilege", L"SeSecurityPrivilege",
        L"SeSyncAgentPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemProfilePrivilege",
        L"SeSystemtimePrivilege", L"SeTakeOwnershipPrivilege", L"SeTcbPrivilege",
        L"SeTrustedCredManAccessPrivilege"
    };
    for (const auto name : administrativePrivileges) {
        LUID identifier{};
        requireWin32(LookupPrivilegeValueW(nullptr, name, &identifier),
                     "administrative privilege lookup failed");
        const bool present = std::any_of(privileges->Privileges,
            privileges->Privileges + privileges->PrivilegeCount, [&](const auto& privilege) {
                return privilege.Luid.LowPart == identifier.LowPart &&
                       privilege.Luid.HighPart == identifier.HighPart;
            });
        require(!present, "protected app token retains an administrative privilege");
    }
}

static Handle unelevatedInteractiveToken() {
    Handle current;
    requireWin32(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &current.value),
                 "manager token unavailable");
    TOKEN_ELEVATION_TYPE elevationType{};
    DWORD size = 0;
    requireWin32(GetTokenInformation(current.value, TokenElevationType, &elevationType,
                                     sizeof(elevationType), &size),
                 "manager elevation type unavailable");
    require(elevationType == TokenElevationTypeFull,
            "protected manager requires an elevated split token");
    TOKEN_LINKED_TOKEN linked{};
    requireWin32(GetTokenInformation(current.value, TokenLinkedToken, &linked, sizeof(linked), &size),
                 "unelevated interactive token unavailable");
    Handle linkedToken(linked.LinkedToken), token;
    requireWin32(DuplicateTokenEx(linkedToken.value,
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, nullptr,
            SecurityImpersonation, TokenPrimary, &token.value),
        "unelevated primary token unavailable");
    verifyUnelevatedToken(token.value);
    const auto result = token.value;
    token.value = nullptr;
    return Handle(result);
}

static void startApp(const fs::path& path, HANDLE job, HANDLE token) {
    if (running(path)) return;
    verifyUnelevatedToken(token);
    for (const auto key : {L"HTTP_PROXY", L"HTTPS_PROXY", L"ALL_PROXY"})
        requireWin32(SetEnvironmentVariableW(key, L"http://127.0.0.1:17891"), "proxy environment failed");
    requireWin32(SetEnvironmentVariableW(L"NO_PROXY", L"localhost,127.0.0.1,::1"),
            "proxy bypass environment failed");
    auto command = quote(path) + L" --proxy-server=http://127.0.0.1:17891";
    const auto directory = path.parent_path();
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    struct Environment {
        LPWCH value;
        ~Environment() { if (value) FreeEnvironmentStringsW(value); }
    } environment{GetEnvironmentStringsW()};
    requireWin32(environment.value != nullptr, "protected app environment unavailable");
    requireWin32(CreateProcessWithTokenW(token, LOGON_WITH_PROFILE, path.c_str(), command.data(),
        CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, environment.value, directory.c_str(),
        &startup, &process), "protected app launch failed");
    Handle child(process.hProcess), thread(process.hThread);
    try {
        Handle childToken;
        requireWin32(OpenProcessToken(child.value, TOKEN_QUERY, &childToken.value),
                     "protected app token unavailable");
        verifyUnelevatedToken(childToken.value);
        requireWin32(AssignProcessToJobObject(job, child.value), "cannot track protected application");
        requireWin32(ResumeThread(thread.value) != DWORD(-1), "cannot resume protected application");
    } catch (...) {
        TerminateProcess(child.value, 1);
        throw;
    }
}

static void verifyLegacyInChild(const fs::path& executable) {
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    auto command = quote(executable) + L" --legacy-audit";
    requireWin32(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process), "legacy task audit launch failed");
    Handle child(process.hProcess), thread(process.hThread);
    if (WaitForSingleObject(child.value, 15000) != WAIT_OBJECT_0) {
        TerminateProcess(child.value, 1);
        throw std::runtime_error("legacy task audit timed out");
    }
    DWORD result = 0;
    require(GetExitCodeProcess(child.value, &result) && result == 0, "legacy task audit failed");
}

static bool lockScope(const Scope& scope) {
    try {
        scope.call(L"lock");
        return scope.call(L"status-lock") == 2 * scope.identities;
    } catch (...) { return false; }
}

struct Watchdog {
    Handle mapping, process;
    WatchState* state = nullptr;

    Watchdog(const fs::path& root, const Scope& scope) {
        SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
        mapping.value = CreateFileMappingW(INVALID_HANDLE_VALUE, &inherit, PAGE_READWRITE, 0,
                                           sizeof(WatchState), nullptr);
        require(mapping.value, "watchdog mapping failed");
        state = static_cast<WatchState*>(MapViewOfFile(mapping.value, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(WatchState)));
        require(state, "watchdog state unavailable");
        try {
            initialize(root, scope);
        } catch (...) {
            UnmapViewOfFile(state);
            throw;
        }
    }

    ~Watchdog() { UnmapViewOfFile(state); }
    void beat() { InterlockedExchange64(&state->progress, static_cast<LONG64>(GetTickCount64())); }
    bool alive() const { return WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT; }
    bool beginClosing() {
        beat();
        const LONG old = InterlockedCompareExchange(&state->phase, WATCH_CLOSING, WATCH_ACTIVE);
        if (old == WATCH_ACTIVE) return true;
        return InterlockedCompareExchange(&state->phase, WATCH_CLOSING, WATCH_STARTUP) == WATCH_STARTUP;
    }

    void initialize(const fs::path& root, const Scope& scope) {
        const auto copy = [](auto& target, const std::wstring& text) {
            require(text.size() < std::size(target), "watchdog path too long");
            std::copy(text.c_str(), text.c_str() + text.size() + 1, target);
        };
        copy(state->log, (root / "logs/native-lite.log").wstring());
        copy(state->scope.helper, scope.helper.wstring());
        copy(state->scope.command, quote(scope.helper) + L" lock " + quote(scope.manifest) + L" 17891");
        const auto me = GetCurrentProcess();
        Handle parent;
        require(DuplicateHandle(me, me, me, &parent.value, PROCESS_TERMINATE | SYNCHRONIZE,
                                TRUE, 0), "watchdog parent handle failed");
        Handle helperPin, manifestPin;
        require(DuplicateHandle(me, scope.helperFile.value, me, &helperPin.value, 0, TRUE,
                                DUPLICATE_SAME_ACCESS) &&
                DuplicateHandle(me, scope.manifestFile.value, me, &manifestPin.value, 0, TRUE,
                                DUPLICATE_SAME_ACCESS), "watchdog file pin failed");
        HANDLE handles[] = {parent.value, mapping.value, helperPin.value, manifestPin.value};
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        require(size != 0, "watchdog handle list size failed");
        std::vector<unsigned char> buffer(size);
        auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        require(InitializeProcThreadAttributeList(attributes, 1, 0, &size), "watchdog handle list failed");
        struct Attributes {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~Attributes() { DeleteProcThreadAttributeList(value); }
        } cleanup{attributes};
        require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles,
                                          sizeof(handles), nullptr, nullptr), "watchdog handle restriction failed");
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION launched{};
        const auto exe = root / "bin/AISLiteWatchdog.exe";
        auto command = quote(exe) + L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(parent.value)) +
            L" " + std::to_wstring(reinterpret_cast<ULONG_PTR>(mapping.value));
        beat();
        require(CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo,
            &launched), "cannot start independent watchdog");
        process.value = launched.hProcess;
        CloseHandle(launched.hThread);
    }
};

static int session(const fs::path& root, const fs::path& executable, const Settings& settings, Log& log) {
    const std::wstring prefix = L"Local\\AISLiteNative-" +
        std::to_wstring(std::hash<std::wstring>{}(root.wstring()));
    Handle mutex(CreateMutexW(nullptr, FALSE, (prefix + L"-owner").c_str()));
    require(mutex.value, "session mutex unavailable");
    Handle request(CreateEventW(nullptr, FALSE, FALSE, (prefix + L"-claude").c_str()));
    require(request.value, "session event unavailable");
    const auto ownership = WaitForSingleObject(mutex.value, 0);
    if (ownership == WAIT_TIMEOUT) {
        require(SetEvent(request.value), "session request failed");
        return 0;
    }
    require(ownership == WAIT_OBJECT_0 || ownership == WAIT_ABANDONED, "session mutex failed");
    struct Ownership {
        HANDLE mutex;
        ~Ownership() { ReleaseMutex(mutex); }
    } release{mutex.value};

    verifyLegacyInChild(executable);
    const Scope scope(root);
    require(fs::is_regular_file(settings.claude) &&
        std::any_of(scope.executables.begin(), scope.executables.end(),
            [&](const auto& item) { return samePath(item, settings.claude); }),
        "configured app outside WFP manifest");
    require(scope.call(L"status-lock") == 2 * scope.identities, "persistent lock missing");
    require(!running(settings.claude), "close existing protected app before starting");
    Handle appToken = unelevatedInteractiveToken();

    Watchdog watchdog(root, scope);
    Gate gate(settings, log);
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    require(job.value && SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
        &limits, sizeof(limits)), "cannot create protected process group");
    gate.watch = watchdog.state;
    bool mustLock = false;
    try {
        mustLock = true;
        scope.call(L"install");
        require(scope.call(L"status") >= 2 * scope.identities, "incomplete WFP base");
        gate.start();
        require(listenerOwner(17891) == GetCurrentProcessId(), "gateway owner mismatch");
        require(gate.safe() && watchdog.alive(), "gateway or watchdog not verified before unlock");
        // Once unlock starts, a hung manager must trigger the watchdog's short deadline.
        watchdog.beat();
        require(InterlockedCompareExchange(&watchdog.state->phase, WATCH_ACTIVE, WATCH_STARTUP) == WATCH_STARTUP,
                "watchdog already recovering");
        scope.call(L"unlock");
        require(scope.call(L"status-lock") == 0 &&
            scope.call(L"status") >= 2 * scope.identities, "WFP unlock verification failed");
        require(gate.safe() && watchdog.alive(), "gateway or watchdog not verified before app launch");
        startApp(settings.claude, job.value, appToken.value);
        log.write("Claude started");
        auto lastSeen = now();
        auto nextInventory = now();
        while (!gate.failed) {
            watchdog.beat();
            if (!gate.fresh()) { gate.stop("verification lease expired"); break; }
            gate.acceptClients();
            if (gate.safe() && WaitForSingleObject(request.value, 0) == WAIT_OBJECT_0) {
                startApp(settings.claude, job.value, appToken.value);
                lastSeen = now();
                log.write("Claude requested");
            }
            if (now() >= nextInventory) {
                require(watchdog.alive(), "independent watchdog stopped");
                if (running(settings.claude)) lastSeen = now();
                if (now() - lastSeen > 30000) break;
                nextInventory = now() + 1000;
            }
            std::this_thread::sleep_for(40ms);
        }
    } catch (const NetworkError& error) {
        gate.stop("startup network error " + std::to_string(error.code));
    } catch (const std::runtime_error& error) {
        gate.stop(error.what());
    } catch (...) {
        gate.stop("session stopped during WFP or app startup");
    }
    if (!watchdog.beginClosing()) {
        WaitForSingleObject(watchdog.process.value, 45000);
        return 3;
    }
    const bool locked = !mustLock || lockScope(scope);
    if (gate.failed) {
        const bool terminated = TerminateJobObject(job.value, 1);
        log.write(terminated ? "protected process group terminated" : "protected process cleanup failed");
    }
    log.write(locked ? "WFP locked; session ended" : "emergency lock could not be confirmed");
    const int result = !locked ? 3 : gate.failed ? 1 : 0;
    if (locked) InterlockedExchange(&watchdog.state->phase, WATCH_CLEAN);
    // The kernel rules and jobs have been handled. A stalled network worker
    // must not hold the session open while its thread is joined.
    TerminateProcess(GetCurrentProcess(), result);
    return result;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 2;
    const std::wstring_view mode(argv[1]);
    if (mode != L"Claude" && mode != L"--audit" && mode != L"--legacy-audit") return 2;
    wchar_t self[32768];
    if (!GetModuleFileNameW(nullptr, self, static_cast<DWORD>(std::size(self)))) return 2;
    const fs::path executable(self);
    const auto root = executable.parent_path().parent_path();
    Log log(root / "logs/native-lite.log");
    if (mode == L"--legacy-audit") {
        try { verifyNoLegacyTasks(); return 0; }
        catch (const std::exception& error) { log.write(error.what()); return 1; }
    }
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return 2;
    int result = 1;
    try {
        const Settings settings(root);
        if (mode == L"--audit") {
            verifyNoLegacyTasks();
            verifyController(settings);
            verifyEgress(settings);
            PROCESS_MEMORY_COUNTERS info{};
            info.cb = sizeof(info);
            require(GetProcessMemoryInfo(GetCurrentProcess(), &info, sizeof(info)), "memory measurement failed");
            std::cout << "NATIVE_PREFLIGHT_OK peak_working_set_bytes=" << info.PeakWorkingSetSize << "\n";
            result = 0;
        } else result = session(root, executable, settings, log);
    } catch (const NetworkError& error) {
        log.write("network transport error " + std::to_string(error.code));
    } catch (const std::runtime_error& error) {
        log.write(error.what());
    } catch (...) {
        log.write("invalid input or unexpected failure");
    }
    WSACleanup();
    return result;
}

