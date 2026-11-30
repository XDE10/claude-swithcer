#include "../native/policy.hpp"
#include <iostream>

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) return 2;
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 2;
    int result = 0;
    try {
        const Settings settings{fs::path(argv[1])};
        const DWORD owner = listenerOwner(settings.controller);
        require(owner && listenerOwner(17892) == owner, "test ports do not share an owner");
        ControllerHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, owner));
        require(process.value, "cannot open service test process");
        verifyControllerProcess(settings, owner, process.value);
        const auto response = parseJson(getController(settings, owner, process.value, "/configs"));
        require(response.at("test") == true, "controller fixture sent an unexpected response");
    } catch (const std::exception& error) {
        std::cerr << error.what() << "\n";
        result = 1;
    }
    WSACleanup();
    return result;
}
