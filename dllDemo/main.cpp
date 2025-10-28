#include <Windows.h>
#include <string>

//禁用安全检查
#ifdef _WIN64
#pragma comment(lib,"../DLLCRTLib_x64.lib")
#pragma comment(linker,"/entry:Super_DllMainCRTStartup")

#else
#pragma comment(lib,"../DLLCRTLib_x86.lib")
#pragma comment(linker,"/entry:Super_DllMainCRTStartup@12")
#endif // _WIN64

DWORD WINAPI TestThreadProc(LPVOID lpThreadParameter) {
    MessageBoxA(NULL, "TestThreadProc", "Hello", MB_OK);
    return 0;
}


BOOL APIENTRY DllMain(HMODULE hModule,
    DWORD  ul_reason_for_call,
    LPVOID lpReserved
)
{
    std::string test = "Hello World";
    bool ret = test.find("Hello");
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        CreateThread(NULL, 0, TestThreadProc, NULL, 0, NULL);
        if(ret)
            MessageBoxA(NULL, test.c_str(), "Hello", MB_OK);
        else
            MessageBoxA(NULL, (test+"(no hello)").c_str(), "Hello", MB_OK);

        break;
    case DLL_THREAD_ATTACH:
        break;
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}