#pragma once

#include "policy.hpp"
#include <bcrypt.h>
#include <sddl.h>
#include <taskschd.h>
#include <userenv.h>
#include <memory>

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
};

template<class T> struct ReleaseCom {
    void operator()(T* ptr) const { ptr->Release(); }
};
template<class T> using Com = std::unique_ptr<T, ReleaseCom<T>>;

inline void inspectTasks(ITaskFolder* folder) {
    const std::array<std::wstring, 7> legacy{L"ClaudeNetworkGuard",L"ClaudeProcessExitEnforcer",
        L"ClaudeGuardFirewallRefresh",L"ClaudeIPv6BindingWatchdog",L"KiroNetworkProtection",
        L"ClaudeGuardTray",L"ClaudeBodyguard"};
    IRegisteredTaskCollection* rawTasks = nullptr;
    require(SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &rawTasks)), "cannot enumerate tasks");
    Com<IRegisteredTaskCollection> tasks(rawTasks);
    LONG count = 0;
    require(SUCCEEDED(tasks->get_Count(&count)), "cannot count tasks");
    for (LONG i = 1; i <= count; ++i) {
        VARIANT index{};
        index.vt = VT_I4;
        index.lVal = i;
        IRegisteredTask* raw = nullptr;
        require(SUCCEEDED(tasks->get_Item(index, &raw)), "cannot read task");
        Com<IRegisteredTask> task(raw);
        BSTR name = nullptr;
        require(SUCCEEDED(task->get_Name(&name)), "cannot read task name");
        const bool match = std::any_of(legacy.begin(), legacy.end(),
            [&](const auto& item) { return _wcsicmp(item.c_str(), name) == 0; });
        SysFreeString(name);
        if (match) {
            VARIANT_BOOL enabled = VARIANT_TRUE;
            require(SUCCEEDED(task->get_Enabled(&enabled)) && enabled == VARIANT_FALSE,
                    "legacy protection task still enabled");
        }
    }
    ITaskFolderCollection* rawFolders = nullptr;
    require(SUCCEEDED(folder->GetFolders(0, &rawFolders)), "cannot enumerate task folders");
    Com<ITaskFolderCollection> folders(rawFolders);
    require(SUCCEEDED(folders->get_Count(&count)), "cannot count task folders");
    for (LONG i = 1; i <= count; ++i) {
        VARIANT index{};
        index.vt = VT_I4;
        index.lVal = i;
        ITaskFolder* raw = nullptr;
        require(SUCCEEDED(folders->get_Item(index, &raw)), "cannot read task folder");
        Com<ITaskFolder> child(raw);
        inspectTasks(child.get());
    }
}

inline void verifyNoLegacyTasks() {
    struct Apartment {
        Apartment() { require(SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)), "COM init failed"); }
        ~Apartment() { CoUninitialize(); }
    } apartment;
    ITaskService* raw = nullptr;
    require(SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_ITaskService, reinterpret_cast<void**>(&raw))), "task scheduler unavailable");
    Com<ITaskService> service(raw);
    const VARIANT empty{};
    require(SUCCEEDED(service->Connect(empty, empty, empty, empty)), "cannot connect task scheduler");
    ITaskFolder* rawFolder = nullptr;
    BSTR root = SysAllocString(L"\\");
    const HRESULT result = service->GetFolder(root, &rawFolder);
    SysFreeString(root);
    require(SUCCEEDED(result), "task root unavailable");
    Com<ITaskFolder> folder(rawFolder);
    inspectTasks(folder.get());
}

inline std::string sha256(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(bool(input), "cannot read WFP helper");
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0,
            "SHA256 unavailable");
    BCRYPT_HASH_HANDLE state = nullptr;
    auto status = BCryptCreateHash(algorithm, &state, nullptr, 0, nullptr, 0, 0);
    unsigned char bytes[32768], hash[32];
    size_t total = 0;
    while (status == 0 && input) {
        input.read(reinterpret_cast<char*>(bytes), sizeof(bytes));
        const auto count = static_cast<ULONG>(input.gcount());
        total += count;
        if (total > 8 * 1024 * 1024) break;
        status = BCryptHashData(state, bytes, count, 0);
    }
    if (status == 0) status = BCryptFinishHash(state, hash, sizeof(hash), 0);
    if (state) BCryptDestroyHash(state);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    require(status == 0 && input.eof() && total <= 8 * 1024 * 1024, "hash failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (auto value : hash) {
        result += hex[value >> 4];
        result += hex[value & 15];
    }
    return result;
}

inline std::wstring quote(const fs::path& path) { return L"\"" + path.wstring() + L"\""; }

struct Scope {
    fs::path helper, manifest;
    Handle helperFile, manifestFile;
    unsigned identities = 0;
    std::vector<fs::path> executables;

    explicit Scope(const fs::path& root) :
        helper(root / "bin" / "wfp_guard.exe"),
        manifest(root / "private" / "claude-manifest.txt"),
        helperFile(CreateFileW(helper.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr)),
        manifestFile(CreateFileW(manifest.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr)) {
        require(helperFile.value != INVALID_HANDLE_VALUE && manifestFile.value != INVALID_HANDLE_VALUE,
                "cannot pin WFP files");
        require(sha256(helper) ==
            "881d4854271fb4ecb5d306d5060bdf1acd9fb7358e61965df412913f7fab84c4",
            "WFP helper hash mismatch");
        struct DerivedSid {
            PSID value = nullptr;
            ~DerivedSid() { if (value) FreeSid(value); }
        } expectedPackage;
        require(SUCCEEDED(DeriveAppContainerSidFromAppContainerName(
                    L"Claude_pzs8sxrjxfjjc", &expectedPackage.value)) && expectedPackage.value,
                "cannot derive Claude package SID");
        std::istringstream input(readFile(manifest, 65536));
        unsigned packageIdentities = 0;
        for (std::string line; std::getline(input, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line.front() == '#') continue;
            require(line.size() > 2 && line[1] == '\t' && (line[0] == 'p' || line[0] == 's'),
                    "invalid WFP identity");
            ++identities;
            if (line[0] == 'p') {
                executables.push_back(utf8Path(line.substr(2)));
            } else {
                PSID actual = nullptr;
                const auto text = utf8Path(line.substr(2)).wstring();
                require(ConvertStringSidToSidW(text.c_str(), &actual), "invalid WFP package SID");
                const bool matches = EqualSid(expectedPackage.value, actual);
                LocalFree(actual);
                require(matches, "unexpected WFP package SID");
                ++packageIdentities;
            }
        }
        require(identities && identities <= 512, "invalid WFP manifest count");
        require(packageIdentities == 1, "Claude package SID missing or duplicated");
    }

    unsigned call(const wchar_t* operation) const {
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        HANDLE read = nullptr, write = nullptr;
        require(CreatePipe(&read, &write, &security, 0), "WFP output pipe failed");
        Handle reader(read), writer(write);
        require(SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0), "WFP pipe setup failed");
        Handle input(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &security, OPEN_EXISTING, 0, nullptr));
        require(input.value != INVALID_HANDLE_VALUE, "WFP null input failed");
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = startup.hStdError = write;
        startup.hStdInput = input.value;
        PROCESS_INFORMATION process{};
        Handle helperJob(CreateJobObjectW(nullptr, nullptr));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        require(helperJob.value && SetInformationJobObject(helperJob.value, JobObjectExtendedLimitInformation,
            &limits, sizeof(limits)), "WFP helper job failed");
        auto command = quote(helper) + L" " + operation;
        const std::wstring_view op(operation);
        if (op == L"install" || op == L"lock") command += L" " + quote(manifest) + L" 17891";
        require(CreateProcessW(helper.c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup, &process), "WFP helper launch failed");
        Handle child(process.hProcess), thread(process.hThread);
        if (!AssignProcessToJobObject(helperJob.value, child.value) || ResumeThread(thread.value) == DWORD(-1)) {
            TerminateProcess(child.value, 1);
            throw std::runtime_error("cannot track WFP helper");
        }
        CloseHandle(writer.value);
        writer.value = nullptr;
        if (WaitForSingleObject(child.value, 15000) != WAIT_OBJECT_0) {
            TerminateProcess(child.value, 1);
            WaitForSingleObject(child.value, 3000);
            throw std::runtime_error("WFP helper timed out");
        }
        DWORD code = 0, size = 0;
        require(GetExitCodeProcess(child.value, &code) && code == 0, "WFP helper failed");
        char output[1024];
        require(ReadFile(read, output, sizeof(output), &size, nullptr) && size < sizeof(output),
                "invalid WFP helper output");
        return parseJson(std::string(output, size)).at("filters").get<unsigned>();
    }
};
