#include <windows.h>
#include <iostream>
#include <string>
int main() {
    std::cout << "==================================================================" << std::endl;
    std::cout << " INICIANDO GERADOR DE TELEMETRIA PE PARA AUDITORIA DBI (FLUXTRACE)" << std::endl;
    std::cout << "==================================================================" << std::endl;

    std::cout << "[*] [Teste 1 - T1622] Consultando APIs IsDebuggerPresent() e CheckRemoteDebuggerPresent()..." << std::endl;
    BOOL dbg = IsDebuggerPresent();
    BOOL rdbg = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &rdbg);
    std::cout << "    [+] Status Debugger Local: " << dbg << " | Remoto: " << rdbg << std::endl;

    std::cout << "[*] [Teste 2 - T1497.003 / T1678] Medindo janela temporal com GetTickCount() + Sleep(500)..." << std::endl;
    DWORD t0 = GetTickCount();
    Sleep(500);
    DWORD delta = GetTickCount() - t0;
    std::cout << "    [i] Delta temporal medido: " << delta << " ms" << std::endl;

    std::cout << "[*] [Teste 3 - T1497.001] Inspecionando hardware (GetSystemInfo) e Registo da BIOS..." << std::endl;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    std::cout << "    [i] Nucleos de CPU (dwNumberOfProcessors): " << si.dwNumberOfProcessors << std::endl;

    HKEY hKey;
    bool vm_detectada = false;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char buf[256] = {0};
        DWORD tam = sizeof(buf);
        if (RegQueryValueExA(hKey, "SystemProductName", NULL, NULL, (LPBYTE)buf, &tam) == ERROR_SUCCESS) {
            std::string prod(buf);
            std::cout << "    [i] Chave SystemProductName lida: " << prod << std::endl;
            if (prod.find("VirtualBox") != std::string::npos || prod.find("VMware") != std::string::npos) {
                std::cout << "    [!] Artefacto de virtualizacao detectado no Registo!" << std::endl;
                vm_detectada = true;
            }
        }
        RegCloseKey(hKey);
    }

    std::cout << "[*] [Teste 4 - T1027.007] Simulando Resolucao Dinamica de API (LoadLibraryA + GetProcAddress)..." << std::endl;
    HMODULE hK32 = LoadLibraryA("kernel32.dll");
    if (hK32) {
        FARPROC fn = GetProcAddress(hK32, "GetCurrentProcessId");
        std::cout << "    [i] Endereco de GetCurrentProcessId resolvido dinamicamente em: " << (void*)fn << std::endl;
        FreeLibrary(hK32);
    }

    std::cout << "------------------------------------------------------------------" << std::endl;
    if (vm_detectada || dbg || delta > 1000) {
        std::cout << "[CONCLUSAO] Ambiente monitorizado/virtualizado identificado (Evasao Ativa -> ExitProcess)." << std::endl;
        ExitProcess(0);
    }
    return 0;
}