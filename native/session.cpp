#include "guard.hpp"
#include "watchdog.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <userenv.h>
#include <appmodel.h>
#include <shlobj.h>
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

template<class T>
static T tokenValue(HANDLE token, TOKEN_INFORMATION_CLASS kind) {
    T value{};
    DWORD size = 0;
    requireWin32(GetTokenInformation(token, kind, &value, sizeof(value), &size), "query token failed");
    return value;
}

static std::vector<unsigned char> tokenData(HANDLE token, TOKEN_INFORMATION_CLASS kind) {
    DWORD size = 0;
    GetTokenInformation(token, kind, nullptr, 0, &size);
    require(size > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "query token size failed");
    std::vector<unsigned char> data(size);
    requireWin32(GetTokenInformation(token, kind, data.data(), size, &size), "query token failed");
    return data;
}

static void requireDesktopToken(HANDLE token, HANDLE expected, bool packagedChild = false) {
    const auto type = tokenValue<TOKEN_ELEVATION_TYPE>(token, TokenElevationType);
    const auto elevated = tokenValue<TOKEN_ELEVATION>(token, TokenElevation).TokenIsElevated;
    // Windows may attach a package token without a linked elevation token.
    // The shell must still be the filtered member of the current UAC pair.
    if (elevated || (type != TokenElevationTypeLimited && !(packagedChild && type == TokenElevationTypeDefault))) {
        throw std::runtime_error("Claude token rejected (type=" + std::to_string(type) +
            ", elevated=" + std::to_string(elevated) + ")");
    }
    const auto label = tokenData(token, TokenIntegrityLevel);
    const auto sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label.data())->Label.Sid;
    const auto rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
    require(rid >= SECURITY_MANDATORY_MEDIUM_RID && rid < SECURITY_MANDATORY_HIGH_RID,
        "Claude requires medium integrity");
    const auto groups = tokenData(token, TokenGroups);
    const auto memberships = reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    for (DWORD i = 0; i < memberships->GroupCount; ++i) {
        const auto& group = memberships->Groups[i];
        require(!(group.Attributes & SE_GROUP_ENABLED) || !IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid),
            "Claude token has enabled administrator membership");
    }
    const auto privileges = tokenData(token, TokenPrivileges);
    const auto assigned = reinterpret_cast<const TOKEN_PRIVILEGES*>(privileges.data());
    for (const auto name : {L"SeAssignPrimaryTokenPrivilege", L"SeBackupPrivilege", L"SeDebugPrivilege",
                            L"SeImpersonatePrivilege", L"SeLoadDriverPrivilege", L"SeRestorePrivilege",
                            L"SeTakeOwnershipPrivilege", L"SeTcbPrivilege"}) {
        LUID dangerous{};
        requireWin32(LookupPrivilegeValueW(nullptr, name, &dangerous), "cannot resolve administrative privilege");
        for (DWORD i = 0; i < assigned->PrivilegeCount; ++i) {
            const auto& id = assigned->Privileges[i].Luid;
            require(id.HighPart != dangerous.HighPart || id.LowPart != dangerous.LowPart,
                "Claude token retains an administrative privilege");
        }
    }
    const auto actualUser = tokenData(token, TokenUser);
    const auto expectedUser = tokenData(expected, TokenUser);
    require(EqualSid(reinterpret_cast<const TOKEN_USER*>(actualUser.data())->User.Sid,
        reinterpret_cast<const TOKEN_USER*>(expectedUser.data())->User.Sid) &&
        tokenValue<DWORD>(token, TokenSessionId) == tokenValue<DWORD>(expected, TokenSessionId),
        "Claude desktop token belongs to another account or session");
}

static void loadDesktopToken(Handle& shell, Handle& desktop) {
    Handle elevated;
    requireWin32(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &elevated.value), "open manager token failed");
    require(tokenValue<TOKEN_ELEVATION_TYPE>(elevated.value, TokenElevationType) == TokenElevationTypeFull,
        "protected task requires an elevated interactive account with UAC enabled");
    // Query the desktop process token without relying on the linked-token handle.
    const auto window = GetShellWindow();
    DWORD shellPid = 0;
    require(window && GetWindowThreadProcessId(window, &shellPid) && shellPid, "interactive shell unavailable");
    shell.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS, FALSE, shellPid);
    requireWin32(shell.value != nullptr, "open interactive shell failed");
    Handle token;
    requireWin32(OpenProcessToken(shell.value, TOKEN_QUERY | TOKEN_DUPLICATE, &token.value),
        "open interactive shell token failed");
    requireDesktopToken(token.value, elevated.value);
    desktop.value = token.value;
    token.value = nullptr;
}

static std::vector<wchar_t> desktopEnvironment(HANDLE token) {
    struct Environment {
        LPVOID value = nullptr;
        ~Environment() { if (value) DestroyEnvironmentBlock(value); }
    } environment;
    requireWin32(CreateEnvironmentBlock(&environment.value, token, FALSE), "create desktop environment failed");
    std::vector<std::wstring> entries;
    for (auto entry = static_cast<const wchar_t*>(environment.value); *entry; entry += std::wcslen(entry) + 1) {
        if (_wcsnicmp(entry, L"HTTP_PROXY=", 11) && _wcsnicmp(entry, L"HTTPS_PROXY=", 12) &&
            _wcsnicmp(entry, L"ALL_PROXY=", 10) && _wcsnicmp(entry, L"NO_PROXY=", 9)) entries.emplace_back(entry);
    }
    entries.insert(entries.end(), {L"HTTP_PROXY=http://127.0.0.1:17891", L"HTTPS_PROXY=http://127.0.0.1:17891",
        L"ALL_PROXY=http://127.0.0.1:17891", L"NO_PROXY=localhost,127.0.0.1,::1"});
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return _wcsicmp(a.c_str(), b.c_str()) < 0; });
    std::vector<wchar_t> block;
    for (const auto& entry : entries) block.insert(block.end(), entry.c_str(), entry.c_str() + entry.size() + 1);
    block.push_back(L'\0');
    return block;
}

static fs::path claudeExecutionAlias() {
    wchar_t* raw = nullptr;
    const HRESULT result = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &raw);
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> folder(raw, CoTaskMemFree);
    require(SUCCEEDED(result) && folder, "cannot resolve local app data for Claude");
    const auto alias = fs::path(folder.get()) / L"Microsoft/WindowsApps/claude-desktop.exe";
    const auto attributes = GetFileAttributesW(alias.c_str());
    require(attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !(attributes & FILE_ATTRIBUTE_DIRECTORY), "Claude MSIX execution alias is unavailable");
    return alias;
}

static void requireClaudeIdentity(HANDLE child, const fs::path& expectedImage) {
    wchar_t image[32768];
    DWORD imageLength = static_cast<DWORD>(std::size(image));
    requireWin32(QueryFullProcessImageNameW(child, 0, image, &imageLength), "read Claude image failed");
    require(samePath(fs::path(std::wstring_view(image, imageLength)), expectedImage),
        "Claude alias resolved to an image outside the protected manifest");
    wchar_t family[128];
    UINT32 familyLength = static_cast<UINT32>(std::size(family));
    require(GetPackageFamilyName(child, &familyLength, family) == ERROR_SUCCESS &&
        std::wstring_view(family) == L"Claude_pzs8sxrjxfjjc", "Claude alias resolved to another package");
}

static fs::path processImage(HANDLE process) {
    wchar_t image[32768];
    DWORD length = static_cast<DWORD>(std::size(image));
    requireWin32(QueryFullProcessImageNameW(process, 0, image, &length), "read launch process image failed");
    return fs::path(std::wstring_view(image, length));
}

struct LaunchHandles {
    HANDLE manager;
    HANDLE job;
};

struct LocalBuffer {
    HLOCAL value = nullptr;
    ~LocalBuffer() { if (value) LocalFree(value); }
};

static void runClaudeLauncher(const fs::path& executable, const fs::path& path, const wchar_t* pipeName) {
    Handle pipe(CreateFileW(pipeName, GENERIC_READ, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    requireWin32(pipe.value != INVALID_HANDLE_VALUE, "cannot connect to protected launcher");
    LaunchHandles handles{};
    DWORD count = 0;
    requireWin32(ReadFile(pipe.value, &handles, sizeof(handles), &count, nullptr) &&
        count == sizeof(handles), "cannot read protected launch handles");
    Handle manager(handles.manager), job(handles.job);
    ULONG serverPid = 0;
    requireWin32(GetNamedPipeServerProcessId(pipe.value, &serverPid), "cannot identify launcher server");
    require(serverPid && serverPid == GetProcessId(manager.value) &&
        WaitForSingleObject(manager.value, 0) == WAIT_TIMEOUT &&
        samePath(processImage(manager.value), executable), "untrusted Claude launcher server");
    Handle parentToken, desktop;
    requireWin32(OpenProcessToken(manager.value, TOKEN_QUERY, &parentToken.value), "open launch parent token failed");
    require(tokenValue<TOKEN_ELEVATION_TYPE>(parentToken.value, TokenElevationType) == TokenElevationTypeFull,
        "launcher parent is not elevated");
    requireWin32(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &desktop.value), "open launcher token failed");
    requireDesktopToken(desktop.value, parentToken.value);

    const auto alias = claudeExecutionAlias();
    auto command = quote(alias) + L" --proxy-server=http://127.0.0.1:17891";
    wchar_t directory[MAX_PATH];
    const auto directoryLength = GetSystemDirectoryW(directory, static_cast<UINT>(std::size(directory)));
    require(directoryLength > 0 && directoryLength < std::size(directory), "cannot resolve the system directory");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    requireWin32(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE,
        CREATE_SUSPENDED, nullptr, directory, &startup, &process), "MSIX activation failed");
    Handle child(process.hProcess), thread(process.hThread);
    try {
        Handle actual;
        requireWin32(OpenProcessToken(child.value, TOKEN_QUERY, &actual.value), "open Claude token failed");
        requireClaudeIdentity(child.value, path);
        requireDesktopToken(actual.value, desktop.value, true);
        requireWin32(AssignProcessToJobObject(job.value, child.value), "cannot track protected application");
        require(WaitForSingleObject(manager.value, 0) == WAIT_TIMEOUT, "launcher parent stopped");
        requireWin32(ResumeThread(thread.value) != DWORD(-1), "cannot resume protected application");
    } catch (...) {
        TerminateProcess(child.value, 1);
        throw;
    }
}

static void startApp(const fs::path& executable, const fs::path& path, HANDLE job, HANDLE shell, HANDLE desktop) {
    if (running(path)) return;
    GUID nonce{};
    wchar_t suffix[40]{};
    require(SUCCEEDED(CoCreateGuid(&nonce)) && StringFromGUID2(nonce, suffix, static_cast<int>(std::size(suffix))),
        "cannot name launcher pipe");
    const std::wstring pipeName = std::wstring(L"\\\\.\\pipe\\AISLiteLaunch-") + suffix;

    const auto user = tokenData(desktop, TokenUser);
    LocalBuffer sid, descriptor;
    LPWSTR sidText = nullptr;
    requireWin32(ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid, &sidText),
        "cannot authorize desktop launcher");
    sid.value = sidText;
    const auto sddl = std::wstring(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;") + sidText + L")";
    PSECURITY_DESCRIPTOR securityDescriptor = nullptr;
    requireWin32(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
        &securityDescriptor, nullptr), "cannot protect launcher pipe");
    descriptor.value = securityDescriptor;
    SECURITY_ATTRIBUTES security{sizeof(security), securityDescriptor, FALSE};
    Handle pipe(CreateNamedPipeW(pipeName.c_str(), PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 4096, 4096, 0, &security));
    requireWin32(pipe.value != INVALID_HANDLE_VALUE, "cannot open launcher pipe");

    auto env = desktopEnvironment(desktop);
    auto command = quote(executable) + L" --launch-claude " + quote(path) + L" " + quote(fs::path(pipeName));
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
    require(bytes > 0, "cannot size desktop launch attributes");
    std::vector<unsigned char> storage(bytes);
    const auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    requireWin32(InitializeProcThreadAttributeList(attributes, 1, 0, &bytes), "cannot initialize desktop launch attributes");
    struct DeleteAttributes {
        LPPROC_THREAD_ATTRIBUTE_LIST value;
        ~DeleteAttributes() { DeleteProcThreadAttributeList(value); }
    } cleanup{attributes};
    requireWin32(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
        &shell, sizeof(shell), nullptr, nullptr), "cannot bind the desktop launcher parent");
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    wchar_t desktopName[] = L"winsta0\\default";
    startup.StartupInfo.lpDesktop = desktopName;
    wchar_t directory[MAX_PATH];
    const auto directoryLength = GetSystemDirectoryW(directory, static_cast<UINT>(std::size(directory)));
    require(directoryLength > 0 && directoryLength < std::size(directory), "cannot resolve launcher directory");
    PROCESS_INFORMATION process{};
    // The helper is unpackaged so ordinary process creation can inherit the
    // verified shell token. Only the helper activates the MSIX application.
    requireWin32(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
        env.data(), directory, &startup.StartupInfo, &process), "cannot start desktop launcher");
    Handle broker(process.hProcess), thread(process.hThread);
    try {
        Handle brokerToken;
        requireWin32(OpenProcessToken(broker.value, TOKEN_QUERY, &brokerToken.value), "open desktop launcher token failed");
        requireDesktopToken(brokerToken.value, desktop);
        requireWin32(ResumeThread(thread.value) != DWORD(-1), "cannot resume desktop launcher");
        const auto deadline = GetTickCount64() + 5500;
        for (;;) {
            if (ConnectNamedPipe(pipe.value, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) break;
            const auto error = GetLastError();
            require(error == ERROR_PIPE_LISTENING && WaitForSingleObject(broker.value, 0) == WAIT_TIMEOUT &&
                GetTickCount64() < deadline, "desktop launcher did not connect");
            Sleep(10);
        }
        ULONG clientPid = 0;
        requireWin32(GetNamedPipeClientProcessId(pipe.value, &clientPid), "cannot identify launcher client");
        require(clientPid == process.dwProcessId, "untrusted launcher client");
        const HANDLE self = GetCurrentProcess();
        LaunchHandles handles{};
        requireWin32(DuplicateHandle(self, self, broker.value, &handles.manager,
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0), "cannot pass launcher parent handle");
        requireWin32(DuplicateHandle(self, job, broker.value, &handles.job,
            JOB_OBJECT_ASSIGN_PROCESS, FALSE, 0), "cannot pass launcher job handle");
        DWORD count = 0;
        requireWin32(WriteFile(pipe.value, &handles, sizeof(handles), &count, nullptr) &&
            count == sizeof(handles), "cannot send protected launch handles");
        const auto now = GetTickCount64();
        require(now < deadline && WaitForSingleObject(broker.value, static_cast<DWORD>(deadline - now)) == WAIT_OBJECT_0,
            "desktop launcher timed out");
        DWORD code = 1;
        requireWin32(GetExitCodeProcess(broker.value, &code), "cannot read desktop launcher exit code");
        require(code == 0, "desktop launcher failed to activate the package");
    } catch (...) {
        TerminateProcess(broker.value, 1);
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

    Handle shell, desktop;
    loadDesktopToken(shell, desktop);
    (void)claudeExecutionAlias();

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
        startApp(executable, settings.claude, job.value, shell.value, desktop.value);
        log.write("Claude started");
        auto lastSeen = now();
        auto nextInventory = now();
        while (!gate.failed) {
            watchdog.beat();
            if (!gate.fresh()) { gate.stop("verification lease expired"); break; }
            gate.acceptClients();
            if (gate.safe() && WaitForSingleObject(request.value, 0) == WAIT_OBJECT_0) {
                startApp(executable, settings.claude, job.value, shell.value, desktop.value);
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
    if (argc < 2) return 2;
    const std::wstring_view mode(argv[1]);
    const bool launcher = mode == L"--launch-claude";
    if (launcher ? argc != 4 : argc != 2) return 2;
    if (!launcher && mode != L"Claude" && mode != L"--audit" && mode != L"--legacy-audit") return 2;
    wchar_t self[32768];
    if (!GetModuleFileNameW(nullptr, self, static_cast<DWORD>(std::size(self)))) return 2;
    const fs::path executable(self);
    if (launcher) {
        try {
            runClaudeLauncher(executable, fs::path(argv[2]), argv[3]);
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what();
            return 1;
        }
    }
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
            Handle shell, desktop;
            loadDesktopToken(shell, desktop);
            (void)claudeExecutionAlias();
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

