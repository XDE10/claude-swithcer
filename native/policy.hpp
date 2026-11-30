#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <charconv>
#include <winhttp.h>
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <set>
#include "json.hpp"

namespace fs = std::filesystem;
using Json = nlohmann::json;

inline fs::path utf8Path(const std::string& text) {
    return fs::path(std::u8string(text.begin(), text.end()));
}

inline void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

inline std::string sha256File(const fs::path& path, size_t limit) {
    std::ifstream input(path, std::ios::binary);
    require(bool(input), "cannot read file for hashing");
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
        if (total > limit) break;
        status = BCryptHashData(state, bytes, count, 0);
    }
    if (status == 0) status = BCryptFinishHash(state, hash, sizeof(hash), 0);
    if (state) BCryptDestroyHash(state);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    require(status == 0 && input.eof() && total <= limit, "hash failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (auto value : hash) {
        result += hex[value >> 4];
        result += hex[value & 15];
    }
    return result;
}

inline std::vector<unsigned char> sidBytes(const std::string& text) {
    const std::wstring wide(text.begin(), text.end());
    PSID parsed = nullptr;
    require(ConvertStringSidToSidW(wide.c_str(), &parsed), "invalid task user SID");
    const bool valid = IsValidSid(parsed);
    const DWORD size = valid ? GetLengthSid(parsed) : 0;
    std::vector<unsigned char> result(size);
    const bool copied = valid && size && CopySid(size, result.data(), parsed);
    LocalFree(parsed);
    require(copied, "invalid task user SID");
    return result;
}

inline std::string readFile(const fs::path& path, size_t maxSize) {
    const auto attr = GetFileAttributesW(path.c_str());
    require(attr != INVALID_FILE_ATTRIBUTES &&
            !(attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)), "invalid input file");
    auto size = fs::file_size(path);
    require(size <= maxSize, "input file too large");
    std::ifstream input(path, std::ios::binary);
    std::string data(size, '\0');
    require(bool(input.read(data.data(), size)), "cannot read input file");
    require(input.peek() == EOF, "input changed while reading");
    if (data.starts_with("\xef\xbb\xbf")) data.erase(0, 3);
    return data;
}

inline Json parseJson(const std::string& data) {
    std::vector<std::set<std::string>> keys;
    return Json::parse(data, [&](int depth, Json::parse_event_t event, Json& value) {
        require(depth <= 32, "JSON nesting limit");
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        if (event == Json::parse_event_t::key)
            require(keys.back().insert(value.get<std::string>()).second, "duplicate JSON key");
        if (event == Json::parse_event_t::object_end) keys.pop_back();
        return true;
    });
}

inline std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}

inline std::string scalar(std::string value) {
    value = trim(value);
    require(!value.empty() && value.find_first_of("&*!|>{[") != 0, "unsupported YAML scalar");
    if (value.front() == '"') return parseJson(value).get<std::string>();
    if (value.front() == '\'') {
        require(value.size() >= 2 && value.back() == '\'', "invalid YAML quote");
        std::string decoded;
        for (size_t i = 1; i + 1 < value.size(); ++i) {
            if (value[i] == '\'') {
                require(i + 2 < value.size() && value[i + 1] == '\'', "invalid YAML quote");
                ++i;
            }
            decoded += value[i];
        }
        return decoded;
    }
    require(value.find_first_of("#\t") == std::string::npos, "ambiguous YAML scalar");
    return value;
}

struct Settings {
    fs::path yaml;
    fs::path claude;
    fs::path flclash;
    std::string ip, node, secret;
    std::string flclashHash;
    bool flclashService;
    std::vector<unsigned char> taskUserSid;
    unsigned short controller;

    explicit Settings(const fs::path& root) {
        auto config = parseJson(readFile(root / "private/config.json", 65536));
        const std::set<std::string> allowed{"proxy_port", "controller_port", "gateway_port",
            "approved_ip", "approved_node", "controller_secret", "claude_exe", "kiro_exe",
            "require_tun", "flclash_config_file", "flclash_exe", "flclash_sha256", "flclash_service",
            "task_user_sid"};
        require(config.is_object(), "invalid settings");
        for (auto i = config.begin(); i != config.end(); ++i)
            require(allowed.contains(i.key()), "unknown setting");
        require(config.at("proxy_port").is_number_integer() && config["proxy_port"] == 17892 &&
                config.at("gateway_port").is_number_integer() && config["gateway_port"] == 17891,
                "unexpected gateway ports");
        const auto port = config.at("controller_port").get<int>();
        require(config["controller_port"].is_number_integer() && port > 0 && port <= 65535 &&
                port != 17891 && port != 17892, "invalid controller port");
        controller = static_cast<unsigned short>(port);
        ip = config.at("approved_ip").get<std::string>();
        node = config.at("approved_node").get<std::string>();
        secret = config.at("controller_secret").get<std::string>();
        require(!trim(node).empty() && node.size() <= 256 && !secret.empty() &&
                secret.size() <= 512 && secret.find_first_of("\r\n") == std::string::npos &&
                secret.find('\0') == std::string::npos, "invalid controller credentials");
        IN_ADDR address{};
        // The deployed approved exit is IPv4. Explicitly reject special-use ranges.
        require(inet_pton(AF_INET, ip.c_str(), &address) == 1, "IPv4 exit required");
        const auto a = ntohl(address.S_un.S_addr);
        const auto first = a >> 24, second = (a >> 16) & 255;
        require(first != 0 && first != 10 && first != 127 && first < 224 &&
                !(first == 100 && second >= 64 && second < 128) &&
                !(first == 169 && second == 254) && !(first == 172 && second >= 16 && second < 32) &&
                !(first == 192 && (second == 0 || second == 168)) &&
                !(first == 198 && (second == 18 || second == 19 || (a >> 8) == 0xc63364)) &&
                (a >> 8) != 0xcb0071, "public exit required");
        yaml = utf8Path(config.at("flclash_config_file").get<std::string>());
        claude = utf8Path(config.at("claude_exe").get<std::string>());
        flclash = utf8Path(config.at("flclash_exe").get<std::string>());
        flclashHash = config.at("flclash_sha256").get<std::string>();
        require(flclashHash.size() == 64 && flclashHash.find_first_not_of("0123456789abcdef") == std::string::npos,
            "invalid FlClash binary fingerprint; rerun full setup");
        flclashService = config.at("flclash_service").get<bool>();
        taskUserSid = sidBytes(config.at("task_user_sid").get<std::string>());
        require(yaml.is_absolute() && claude.is_absolute() && flclash.is_absolute(),
                "absolute configuration paths required");
    }
};

inline void verifyRoute(const Settings& settings) {
    std::istringstream input(readFile(settings.yaml, 8 * 1024 * 1024));
    std::vector<std::map<std::string, std::string>> entries;
    unsigned sections = 0;
    bool inside = false;
    for (std::string line; std::getline(input, line);) {
        const auto clean = trim(line);
        if (clean.empty() || clean.front() == '#') continue;
        if (line.front() != ' ' && line.front() != '\t') {
            const auto colon = line.find(':');
            inside = colon != std::string::npos && trim(line.substr(0, colon)) == "listeners";
            if (inside) {
                const auto value = trim(line.substr(colon + 1));
                require(++sections == 1 && (value.empty() || value.front() == '#'),
                        "ambiguous listeners section");
            }
            continue;
        }
        if (!inside) continue;
        if (line.starts_with("  - ")) entries.emplace_back();
        else require(line.starts_with("    "), "unsupported listener indentation");
        const auto field = line.substr(4);
        const auto colon = field.find(':');
        require(!entries.empty() && colon != std::string::npos, "invalid listener property");
        const auto key = trim(field.substr(0, colon));
        require(!key.empty() && key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
                == std::string::npos, "invalid listener key");
        require(entries.back().emplace(key, scalar(field.substr(colon + 1))).second,
                "duplicate listener property");
    }
    unsigned matches = 0;
    for (auto& entry : entries) {
        if (!entry.contains("name") || entry["name"] != "ai-switcher-lite-in") {
            require(!entry.contains("port") || entry["port"] != "17892", "listener port reused");
            continue;
        }
        require(++matches == 1 && entry.size() == 6 &&
                (entry.at("type") == "http" || entry.at("type") == "mixed") &&
                entry.at("listen") == "127.0.0.1" && entry.at("port") == "17892" &&
                entry.at("udp") == "false" && entry.at("proxy") == settings.node,
                "listener pin mismatch");
    }
    require(matches == 1, "dedicated listener absent");
}

struct HttpHandle {
    HINTERNET value;
    explicit HttpHandle(HINTERNET handle) : value(handle) { require(value != nullptr, "HTTP handle failed"); }
    ~HttpHandle() { WinHttpCloseHandle(value); }
    HttpHandle(const HttpHandle&) = delete;
};

struct NetworkError : std::exception {
    DWORD code;
    explicit NetworkError(DWORD value) : code(value) {}
};

inline void httpOk(BOOL result) {
    if (!result) throw NetworkError(GetLastError());
}

inline std::string httpGet(const std::wstring& host, unsigned short port, const std::wstring& path,
                           const wchar_t* headers, bool proxy, size_t limit) {
    HttpHandle session(WinHttpOpen(L"AI Switcher Lite/Native", proxy ? WINHTTP_ACCESS_TYPE_NAMED_PROXY :
        WINHTTP_ACCESS_TYPE_NO_PROXY, proxy ? L"127.0.0.1:17892" : nullptr, nullptr, 0));
    const int timeout = proxy ? 3500 : 1400;
    httpOk(WinHttpSetTimeouts(session.value, timeout, timeout, timeout, timeout));
    HttpHandle connection(WinHttpConnect(session.value, host.c_str(), port, 0));
    HttpHandle request(WinHttpOpenRequest(connection.value, L"GET", path.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, proxy ? WINHTTP_FLAG_SECURE : 0));
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    httpOk(WinHttpSetOption(request.value, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)));
    httpOk(WinHttpSendRequest(request.value, headers, headers ? DWORD(-1) : 0, nullptr, 0, 0, 0));
    httpOk(WinHttpReceiveResponse(request.value, nullptr));
    DWORD status = 0, length = sizeof(status);
    httpOk(WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &length, WINHTTP_NO_HEADER_INDEX));
    if (status == 429 || (status >= 500 && status <= 599)) throw NetworkError(status);
    require(status == 200, "HTTP status refused");
    std::string result;
    char buffer[4096];
    DWORD count = 0;
    do {
        httpOk(WinHttpReadData(request.value, buffer, sizeof(buffer), &count));
        require(result.size() + count <= limit, "HTTP response too large");
        result.append(buffer, count);
    } while (count);
    return result;
}

inline std::vector<unsigned char> tcpOwnerTable(TCP_TABLE_CLASS type) {
    DWORD size = 0;
    require(GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, type, 0)
            == ERROR_INSUFFICIENT_BUFFER, "cannot size listener table");
    std::vector<unsigned char> buffer(size + 4096);
    size = static_cast<DWORD>(buffer.size());
    require(GetExtendedTcpTable(buffer.data(), &size, FALSE, AF_INET, type, 0)
            == NO_ERROR, "cannot read TCP owner table");
    return buffer;
}

inline DWORD listenerOwner(unsigned short port) {
    const auto buffer = tcpOwnerTable(TCP_TABLE_OWNER_PID_LISTENER);
    const auto table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    DWORD owner = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwLocalAddr == htonl(INADDR_LOOPBACK) && ntohs(static_cast<u_short>(row.dwLocalPort)) == port) {
            require(owner == 0, "listener ownership ambiguous");
            owner = row.dwOwningPid;
        }
    }
    return owner;
}

struct ControllerHandle {
    HANDLE value = nullptr;
    explicit ControllerHandle(HANDLE handle = nullptr) : value(handle) {}
    ~ControllerHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    ControllerHandle(const ControllerHandle&) = delete;
};

inline std::vector<unsigned char> controllerTokenData(HANDLE token, TOKEN_INFORMATION_CLASS kind) {
    DWORD size = 0;
    GetTokenInformation(token, kind, nullptr, 0, &size);
    require(size && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "cannot size controller token");
    std::vector<unsigned char> data(size);
    require(GetTokenInformation(token, kind, data.data(), size, &size), "cannot read controller token");
    return data;
}

inline bool sameTokenUser(HANDLE token, const std::vector<unsigned char>& expected) {
    const auto actual = controllerTokenData(token, TokenUser);
    const auto actualUser = reinterpret_cast<const TOKEN_USER*>(actual.data());
    return IsValidSid(actualUser->User.Sid) &&
        EqualSid(actualUser->User.Sid, reinterpret_cast<PSID>(const_cast<unsigned char*>(expected.data())));
}

inline void verifyControllerProcess(const Settings& settings, DWORD owner, HANDLE process) {
    std::wstring image(32768, L'\0');
    DWORD length = static_cast<DWORD>(image.size());
    require(QueryFullProcessImageNameW(process, 0, image.data(), &length),
            "cannot identify controller image");
    image.resize(length);
    require(_wcsicmp(image.c_str(), settings.flclash.c_str()) == 0,
            "controller image path mismatch");

    ControllerHandle processToken;
    require(OpenProcessToken(process, TOKEN_QUERY, &processToken.value),
            "cannot inspect controller user");
    ControllerHandle managerToken;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &managerToken.value),
            "cannot inspect task user");
    require(sameTokenUser(managerToken.value, settings.taskUserSid), "manager belongs to another user");
    DWORD controllerSession = 0, managerSession = 0;
    require(ProcessIdToSessionId(owner, &controllerSession) &&
            ProcessIdToSessionId(GetCurrentProcessId(), &managerSession), "cannot identify controller session");
    if (settings.flclashService) {
        static const auto systemSid = sidBytes("S-1-5-18");
        require(controllerSession == 0 && sameTokenUser(processToken.value, systemSid),
            "controller is not the enrolled LocalSystem service core");
    } else {
        require(controllerSession == managerSession && sameTokenUser(processToken.value, settings.taskUserSid),
            "controller is not the enrolled interactive core");
    }
    require(sha256File(fs::path(image), 128 * 1024 * 1024) == settings.flclashHash,
        "controller binary changed; rerun full setup to enroll the trusted update");
}

inline void requirePinnedController(const Settings& settings, DWORD owner, HANDLE process) {
    require(WaitForSingleObject(process, 0) == WAIT_TIMEOUT &&
            listenerOwner(settings.controller) == owner && listenerOwner(17892) == owner,
            "controller listener changed");
}

inline bool controllerConnectionOwnedBy(SOCKET socket, unsigned short port, DWORD owner) {
    sockaddr_in local{};
    int length = sizeof(local);
    require(getsockname(socket, reinterpret_cast<sockaddr*>(&local), &length) == 0,
        "cannot inspect controller connection");
    const auto buffer = tcpOwnerTable(TCP_TABLE_OWNER_PID_CONNECTIONS);
    const auto table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwState == MIB_TCP_STATE_ESTAB && row.dwLocalAddr == htonl(INADDR_LOOPBACK) &&
            row.dwRemoteAddr == local.sin_addr.s_addr && ntohs(static_cast<u_short>(row.dwLocalPort)) == port &&
            static_cast<u_short>(row.dwRemotePort) == local.sin_port && row.dwOwningPid == owner) {
            return true;
        }
    }
    return false;
}

inline std::string getController(const Settings& settings, DWORD owner, HANDLE process, const std::string& path) {
    struct Connection {
        SOCKET value = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ~Connection() { if (value != INVALID_SOCKET) closesocket(value); }
    } connection;
    require(connection.value != INVALID_SOCKET, "cannot open controller socket");
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target.sin_port = htons(settings.controller);
    DWORD timeout = 1400;
    require(setsockopt(connection.value, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
        sizeof(timeout)) == 0 && setsockopt(connection.value, SOL_SOCKET, SO_RCVTIMEO,
        reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0, "cannot bound controller socket");
    if (connect(connection.value, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) != 0)
        throw NetworkError(static_cast<DWORD>(WSAGetLastError()));
    requirePinnedController(settings, owner, process);
    require(controllerConnectionOwnedBy(connection.value, settings.controller, owner),
        "connected controller belongs to another process");

    // HTTP/1.0 asks the local Go controller for a close-delimited, uncompressed response.
    const std::string request = "GET " + path + " HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        "Authorization: Bearer " + settings.secret + "\r\n\r\n";
    for (size_t offset = 0; offset < request.size();) {
        const int count = send(connection.value, request.data() + offset,
            static_cast<int>(request.size() - offset), 0);
        if (count <= 0) throw NetworkError(static_cast<DWORD>(WSAGetLastError()));
        offset += static_cast<size_t>(count);
    }

    constexpr size_t bodyLimit = 524288, headerLimit = 16384;
    const auto deadline = GetTickCount64() + timeout;
    std::string response;
    char chunk[4096];
    for (;;) {
        require(GetTickCount64() < deadline, "controller response deadline expired");
        const int count = recv(connection.value, chunk, sizeof(chunk), 0);
        if (count < 0) throw NetworkError(static_cast<DWORD>(WSAGetLastError()));
        if (count == 0) break;
        require(response.size() + static_cast<size_t>(count) <= bodyLimit + headerLimit,
            "controller response too large");
        response.append(chunk, count);
    }
    const size_t headerEnd = response.find("\r\n\r\n");
    require(headerEnd != std::string::npos && headerEnd <= headerLimit &&
        (response.starts_with("HTTP/1.0 ") || response.starts_with("HTTP/1.1 ")),
        "invalid controller HTTP response");
    unsigned status = 0;
    const auto statusBegin = response.data() + 9;
    const auto statusEnd = statusBegin + 3;
    require(response.size() > 12 && response[12] == ' ' &&
        std::from_chars(statusBegin, statusEnd, status).ptr == statusEnd, "invalid controller HTTP status");
    if (status == 429 || (status >= 500 && status <= 599)) throw NetworkError(status);
    require(status == 200 && response.size() - headerEnd - 4 <= bodyLimit, "controller HTTP response refused");
    return response.substr(headerEnd + 4);
}

inline void verifyController(const Settings& settings) {
    verifyRoute(settings);
    const auto owner = listenerOwner(settings.controller);
    require(owner && listenerOwner(17892) == owner, "controller and proxy owner mismatch");
    ControllerHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, owner));
    require(process.value, "cannot pin controller process");
    verifyControllerProcess(settings, owner, process.value);
    require(settings.secret.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=")
            == std::string::npos, "unsupported controller secret format");
    const auto get = [&](const std::string& path) {
        return parseJson(getController(settings, owner, process.value, path));
    };
    const auto live = get("/configs");
    const auto& tun = live.at("tun");
    const auto& hijack = tun.at("dns-hijack");
    require(live.at("mode") == "rule" && live.at("ipv6") == false &&
            tun.at("enable") == true && tun.at("auto-route") == true && hijack.is_array() &&
            std::any_of(hijack.begin(), hijack.end(), [](const Json& rule) {
                return rule == "any:53" || rule == "udp://any:53";
            }), "FlClash TUN or DNS policy changed");
    DWORD interfaceIndex = 0;
    IN_ADDR dns{};
    require(inet_pton(AF_INET, "198.18.0.2", &dns) == 1 &&
            GetBestInterface(dns.S_un.S_addr, &interfaceIndex) == NO_ERROR,
            "FlClash DNS route missing");
    MIB_IF_ROW2 dnsInterface{};
    dnsInterface.InterfaceIndex = interfaceIndex;
    const auto device = tun.at("device").get<std::string>();
    require(!device.empty() && GetIfEntry2(&dnsInterface) == NO_ERROR &&
            _wcsicmp(dnsInterface.Alias, utf8Path(device).c_str()) == 0,
            "FlClash does not own the Windows DNS route");
    std::string route = "/proxies/";
    constexpr char hex[] = "0123456789ABCDEF";
    for (unsigned char c : settings.node) {
        route += '%';
        route += hex[c >> 4];
        route += hex[c & 15];
    }
    const auto node = get(route);
    auto type = node.at("type").get<std::string>();
    for (auto& c : type) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    // Mihomo controller leaf types reviewed for this policy. Unknown or newly introduced
    // types remain locked out until their routing semantics and controller shape are reviewed.
    static const std::set<std::string> concreteTypesV1{"ANYTLS","HTTP","HYSTERIA","HYSTERIA2",
        "MASQUE","MIERU","SHADOWSOCKS","SHADOWSOCKSR","SNELL","SOCKS5","SSH","TROJAN",
        "TUIC","VLESS","VMESS","WIREGUARD"};
    require(concreteTypesV1.contains(type) && !node.contains("all") && !node.contains("now") &&
            node.at("name").get<std::string>() == settings.node,
            "node is not an approved concrete outbound");
}

inline void verifyEgress(const Settings& settings) {
    require(trim(httpGet(L"api.ipify.org", 443, L"/", nullptr, true, 512)) == settings.ip,
            "first exit IP mismatch");
    require(trim(httpGet(L"ipinfo.io", 443, L"/ip", nullptr, true, 512)) == settings.ip,
            "second exit IP mismatch");
}
