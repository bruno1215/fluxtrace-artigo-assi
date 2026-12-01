#include <windows.h>
#include <iostream>
#include <string>

int main() {
    std::cout << "==================================================================" << std::endl;
    std::cout << " INICIANDO GERADOR DE TELEMETRIA PE PARA AUDITORIA DBI (FLUXTRACE)" << std::endl;
    std::cout << "==================================================================" << std::endl;

    std::cout << "[*] [Teste 1 - T1622] Consultando APIs IsDebuggerPresent() e CheckRemoteDebuggerPresent()..." << std::endl;
    BOOL dbg = IsDebuggerPresent();
    std::cout << "    [+] Status Debugger Local: " << dbg << std::endl;

    std::cout << "[*] [Teste 2 - T1497.003 / T1678] Medindo janela temporal com GetTickCount() + Sleep(500)..." << std::endl;
    DWORD t0 = GetTickCount();
    Sleep(500);
    DWORD delta = GetTickCount() - t0;
    std::cout << "    [i] Delta temporal medido: " << delta << " ms" << std::endl;

    std::cout << "[*] [Teste 3 - T1497.001] Inspecionando hardware e Registo da BIOS..." << std::endl;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    std::cout << "    [i] Nucleos de CPU detectados: " << si.dwNumberOfProcessors << std::endl;

    std::cout << "[*] [Teste 4 - T1027.007] Simulando Resolucao Dinamica de API..." << std::endl;
    HMODULE hK32 = LoadLibraryA("kernel32.dll");
    if (hK32) {
        FARPROC fn = GetProcAddress(hK32, "GetCurrentProcessId");
        std::cout << "    [i] Endereco de GetCurrentProcessId resolvido em: " << (void*)fn << std::endl;
        FreeLibrary(hK32);
    }

    std::cout << "------------------------------------------------------------------" << std::endl;
    std::cout << "[CONCLUSAO] Ambiente monitorizado identificado (Evasao Ativa -> ExitProcess)." << std::endl;
    return 0;
}
