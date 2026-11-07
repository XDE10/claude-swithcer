// A live, isolated regression. Clone the installed filters onto a disposable
// executable under a dynamic WFP session, leaving production rules untouched.
#include "../native/guard.hpp"
#include <fwpmu.h>
#include <cstring>

static GUID guid(const wchar_t* text) {
    GUID result{};
    require(SUCCEEDED(CLSIDFromString(text, &result)), "invalid GUID");
    return result;
}

static void wfp(DWORD code, const char* action) {
    if (code != ERROR_SUCCESS) throw std::runtime_error(std::string(action) + ": " + std::to_string(code));
}

struct Engine {
    HANDLE value = nullptr;
    GUID sublayer{};
    Engine() {
        FWPM_SESSION0 session{};
        constexpr UINT32 dynamicSession = 1; // FWPM_SESSION_FLAG_DYNAMIC
        session.flags = dynamicSession;
        wfp(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &value), "WFP open");
        try {
            require(SUCCEEDED(CoCreateGuid(&sublayer)), "cannot create test GUID");
            FWPM_SUBLAYER0 layer{};
            layer.subLayerKey = sublayer;
            layer.displayData.name = const_cast<wchar_t*>(L"AIS Lite isolated socket test");
            layer.weight = 0xE000;
            wfp(FwpmSubLayerAdd0(value, &layer, nullptr), "test sublayer");
        } catch (...) {
            FwpmEngineClose0(value);
            throw;
        }
    }
    ~Engine() { FwpmEngineClose0(value); }
};

struct Identity {
    FWP_BYTE_BLOB* value = nullptr;
    explicit Identity(const fs::path& path) {
        wfp(FwpmGetAppIdFromFileName0(path.c_str(), &value), "application identity");
    }
    ~Identity() { FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
};

static unsigned cloneFilters(const Engine& engine, const GUID& provider, const GUID& layer,
                             const Identity& source, const Identity& probe) {
    const auto app = guid(L"{D78E1E87-8644-4EA5-9437-D809ECEFC971}");
    FWPM_FILTER_ENUM_TEMPLATE0 query{};
    query.providerKey = const_cast<GUID*>(&provider);
    query.layerKey = layer;
    query.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
    query.actionMask = 0xffffffffu;
    HANDLE enumeration = nullptr;
    wfp(FwpmFilterCreateEnumHandle0(engine.value, &query, &enumeration), "filter enumeration");
    struct Enum {
        HANDLE engine, value;
        ~Enum() { FwpmFilterDestroyEnumHandle0(engine, value); }
    } handle{engine.value, enumeration};
    unsigned cloned = 0;
    for (;;) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 count = 0;
        wfp(FwpmFilterEnum0(engine.value, enumeration, 128, &entries, &count), "filter read");
        struct Entries {
            FWPM_FILTER0** value;
            ~Entries() { if (value) FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
        } batch{entries};
        for (UINT32 i = 0; i < count; ++i) {
            const auto& original = *entries[i];
            if (!original.providerKey || !IsEqualGUID(*original.providerKey, provider)) continue;
            for (UINT32 c = 0; c < original.numFilterConditions; ++c) {
                const auto& condition = original.filterCondition[c];
                if (!IsEqualGUID(condition.fieldKey, app) || condition.conditionValue.type != FWP_BYTE_BLOB_TYPE)
                    continue;
                const auto blob = condition.conditionValue.byteBlob;
                if (blob->size != source.value->size ||
                    std::memcmp(blob->data, source.value->data, blob->size) != 0) continue;
                require(original.action.type == FWP_ACTION_BLOCK && condition.matchType == FWP_MATCH_EQUAL,
                        "unexpected production rule");
                std::vector<FWPM_FILTER_CONDITION0> conditions(original.filterCondition,
                    original.filterCondition + original.numFilterConditions);
                conditions[c].conditionValue.byteBlob = probe.value;
                FWPM_FILTER0 filter{};
                require(SUCCEEDED(CoCreateGuid(&filter.filterKey)), "cannot create filter GUID");
                filter.displayData.name = const_cast<wchar_t*>(L"AIS Lite isolated socket test");
                filter.layerKey = layer;
                filter.subLayerKey = engine.sublayer;
                filter.weight = original.weight;
                filter.action.type = FWP_ACTION_BLOCK;
                filter.numFilterConditions = static_cast<UINT32>(conditions.size());
                filter.filterCondition = conditions.data();
                wfp(FwpmFilterAdd0(engine.value, &filter, nullptr, nullptr), "clone production rule");
                ++cloned;
                break;
            }
        }
        if (count < 128) return cloned;
    }
}

static sockaddr_storage address(const wchar_t* host, unsigned short port) {
    sockaddr_storage result{};
    auto& ipv4 = reinterpret_cast<sockaddr_in&>(result);
    if (InetPtonW(AF_INET, host, &ipv4.sin_addr) == 1) {
        ipv4.sin_family = AF_INET;
        ipv4.sin_port = htons(port);
    } else {
        auto& ipv6 = reinterpret_cast<sockaddr_in6&>(result);
        require(InetPtonW(AF_INET6, host, &ipv6.sin6_addr) == 1, "non-numeric probe address");
        ipv6.sin6_family = AF_INET6;
        ipv6.sin6_port = htons(port);
    }
    return result;
}

static int addressSize(const sockaddr_storage& address) {
    return address.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
}

struct Endpoint {
    SOCKET value = INVALID_SOCKET;
    unsigned short port = 0;
    Endpoint(const wchar_t* host, bool udp, unsigned short requested = 0) {
        auto endpoint = address(host, requested);
        value = socket(endpoint.ss_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
        try {
            int size = addressSize(endpoint);
            require(value != INVALID_SOCKET &&
                bind(value, reinterpret_cast<const sockaddr*>(&endpoint), size) == 0 &&
                (udp || listen(value, 32) == 0) &&
                getsockname(value, reinterpret_cast<sockaddr*>(&endpoint), &size) == 0, "test bind failed");
            port = ntohs(endpoint.ss_family == AF_INET ?
                reinterpret_cast<sockaddr_in&>(endpoint).sin_port :
                reinterpret_cast<sockaddr_in6&>(endpoint).sin6_port);
        } catch (...) {
            if (value != INVALID_SOCKET) closesocket(value);
            throw;
        }
    }
    ~Endpoint() { closesocket(value); }
};

static DWORD runProbe(const fs::path& executable, const wchar_t* host, unsigned short port, bool udp) {
    auto command = quote(executable) + L" --probe " + host + L" " + std::to_wstring(port) +
        (udp ? L" udp" : L" tcp");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &startup, &process), "cannot start probe");
    Handle child(process.hProcess), thread(process.hThread);
    if (WaitForSingleObject(child.value, 4000) != WAIT_OBJECT_0) {
        TerminateProcess(child.value, 1);
        throw std::runtime_error("socket probe timeout");
    }
    DWORD result = 0;
    require(GetExitCodeProcess(child.value, &result), "cannot read probe result");
    return result;
}

static bool received(const Endpoint& endpoint) {
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(endpoint.value, &readable);
    timeval timeout{0, 300000};
    const int ready = select(0, &readable, nullptr, nullptr, &timeout);
    require(ready >= 0, "UDP listener readiness failed");
    if (!ready) return false;
    char payload[32];
    require(recv(endpoint.value, payload, sizeof(payload), 0) == 4, "invalid test datagram");
    return true;
}

static void regression(const fs::path& self, const fs::path& target, const Settings& config,
                       const wchar_t* localV4, std::ostream& report) {
    const auto ipv4 = guid(L"{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}");
    const auto ipv6 = guid(L"{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}");
    const std::array<GUID, 2> providers{
        guid(L"{B12DA178-E532-4E0C-94DF-1311818EE391}"),
        guid(L"{3FD89B71-1DAC-4C52-B49C-D1C20535A691}")
    };
    Endpoint direct(localV4, false), bypass(L"127.0.0.1", false), ipv6Other(L"::1", false);
    Endpoint udp(L"127.0.0.1", true, 17891);
    Endpoint dnsUdp(L"127.0.0.1", true, 53), dnsTcp(L"127.0.0.1", false, 53);
    const Identity probe(target);
    bool passed = true;
    for (unsigned i = 0; i < providers.size(); ++i) {
        const Identity actual(config.clients[i]);
        const Engine engine;
        const auto v4 = cloneFilters(engine, providers[i], ipv4, actual, probe);
        const auto v6 = cloneFilters(engine, providers[i], ipv6, actual, probe);
        report << (i == 0 ? "Claude " : "Kiro ") << "cloned IPv4=" << v4
               << " IPv6=" << v6 << std::endl;
        require(v4 == (i == 0 ? 3u : 5u) && v6 == (i == 0 ? 1u : 3u),
                "unexpected installed filter count");
        const auto check = [&](const char* name, const wchar_t* host, unsigned short port, bool allowed) {
            const auto control = runProbe(self, host, port, false);
            const auto protectedResult = runProbe(target, host, port, false);
            const bool ok = control == 0 && protectedResult == (allowed ? 0u : WSAEACCES);
            report << (i == 0 ? "Claude " : "Kiro ") << name << " control=" << control
                   << " protected=" << protectedResult << (ok ? " OK" : " FAILED") << std::endl;
            passed = passed && ok;
        };
        const auto checkUdp = [&](const char* name, const Endpoint& endpoint) {
            const auto control = runProbe(self, L"127.0.0.1", endpoint.port, true);
            const bool controlReceived = received(endpoint);
            const auto protectedResult = runProbe(target, L"127.0.0.1", endpoint.port, true);
            const bool protectedReceived = received(endpoint);
            const bool ok = control == 0 && controlReceived && !protectedReceived;
            report << (i == 0 ? "Claude " : "Kiro ") << name << " control-received=" << controlReceived
                   << " protected-received=" << protectedReceived << " send-result=" << protectedResult
                   << (ok ? " OK" : " FAILED") << std::endl;
            passed = passed && ok;
        };
        check("approved-gate", L"127.0.0.1", 17891, true);
        check("direct-local-ipv4", localV4, direct.port, false);
        check("alternate-loopback", L"127.0.0.1", bypass.port, false);
        check("flclash-bypass", L"127.0.0.1", 17892, false);
        check("alternate-ipv6-loopback", L"::1", ipv6Other.port, false);
        checkUdp("udp-on-approved-port", udp);
        checkUdp("direct-dns-udp-socket", dnsUdp);
        check("direct-dns-tcp-socket", L"127.0.0.1", dnsTcp.port, false);
        if (i == 1) check("kiro-local-gateway", L"::1", 5476, true);
    }
    require(passed, "one or more socket checks failed");
}

int wmain(int argc, wchar_t** argv) {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return 1;
    if (argc == 5 && std::wstring_view(argv[1]) == L"--probe") {
        const bool udp = std::wstring_view(argv[4]) == L"udp";
        const auto target = address(argv[2], static_cast<unsigned short>(_wtoi(argv[3])));
        const auto sock = socket(target.ss_family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
        if (sock == INVALID_SOCKET) return WSAGetLastError();
        const auto endpoint = reinterpret_cast<const sockaddr*>(&target);
        const auto result = udp ? sendto(sock, "test", 4, 0, endpoint, addressSize(target)) :
            connect(sock, endpoint, addressSize(target));
        const int code = result == SOCKET_ERROR ? WSAGetLastError() : 0;
        closesocket(sock);
        return code;
    }
    if (argc != 2) return 2;
    const fs::path self(argv[0]);
    const auto root = self.parent_path().parent_path();
    std::ofstream report(root / "reports/native-wfp-regression.log");
    try {
        const auto target = self.parent_path() /
            ("AISLiteWfpScopedProbe-" + std::to_string(GetCurrentProcessId()) + ".exe");
        require(CopyFileW(self.c_str(), target.c_str(), TRUE), "cannot stage probe copy");
        struct Cleanup { fs::path path; ~Cleanup() { DeleteFileW(path.c_str()); } } cleanup{target};
        regression(self, target, Settings(root), argv[1], report);
        report << "PASS" << std::endl;
        return 0;
    } catch (const std::exception& error) {
        report << "FAIL " << error.what() << std::endl;
        return 1;
    }
}
