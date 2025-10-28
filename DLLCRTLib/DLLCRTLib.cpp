#include <Windows.h>
#include "WinPEB.h"

//禁用安全检查，SDL检查
//运行库使用MT
//内联函数扩展：默认值
//如果还是有问题禁用代码优化


extern"C" BOOL WINAPI _DllMainCRTStartup(
    HANDLE  hDllHandle,
    DWORD   dwReason,
    LPVOID  lpreserved
);
#ifdef _WIN64
extern"C" LPVOID GetPEB();
#else
LPVOID GetPEB()
{
    LPVOID retD = NULL;
    __asm {
        push eax;
        mov eax, fs: [0x30]
            mov retD, eax
            pop eax;
    }
    return retD;
}
#endif // _WIN64

typedef struct _UNICODE_STRING
{
    USHORT  Length;     //UNICODE占用的内存字节数，个数*2；
    USHORT  MaximumLength;
    PWSTR  Buffer;
}UNICODE_STRING, * PUNICODE_STRING;

typedef struct _ANSI_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
}ANSI_STRING, * PANSI_STRING;

#ifdef _WIN64
#define LIST_ENTRY_T LIST_ENTRY_T64
#define LDR_DATA_TABLE_ENTRY LDR_DATA_TABLE_ENTRY64
#define TEB TEB64
#define PEB_LDR_DATA PEB_LDR_DATA64
#define PEB PEB64
#define LPVOID_TYPE DWORD64
#else
#define LIST_ENTRY_T LIST_ENTRY_T32
#define LDR_DATA_TABLE_ENTRY LDR_DATA_TABLE_ENTRY32
#define TEB TEB32
#define PEB_LDR_DATA PEB_LDR_DATA32
#define PEB PEB32
#define LPVOID_TYPE DWORD
#endif

#define RVA_TO_VA(ba,va) (((LPVOID_TYPE)(ba))+((LPVOID_TYPE)(va)))

namespace String {
    int wcscmp(LPCWSTR pStr1, LPCWSTR pStr2) {
        int ret = 0;
        for (int i = 0; pStr1[i] != 0 || pStr2[i] != 0; i++) {
            ret = pStr1[i] - pStr2[i];
            if (ret != 0)
                break;
        }
        return ret;
    }
    int strcmp(LPCSTR pStr1, LPCSTR pStr2) {
        int ret = 0;
        for (int i = 0; pStr1[i] != 0 || pStr2[i] != 0; i++) {
            ret = pStr1[i] - pStr2[i];
            if (ret != 0)
                break;
        }
        return ret;
    }
    int strcpy(LPSTR des, int desSize, LPCSTR src) {
        int num = 0;
        while ((des[num] = src[num]) != '\0' && num < desSize)
            num++;
        return num;
    }
    int strcpy(LPWSTR des,int desSize, LPCWSTR src) {
        int num = 0;
        while ((des[num] = src[num]) != '\0' && num < desSize/2)
            num++;
        return num;
    }

    size_t strlen(LPCSTR pStr) {
        size_t len = 0;
        for (; pStr[len] != 0; len++);
        return len;
    }
};

struct APITool {
public:
    NTSTATUS(WINAPI* m_RtlAnsiStringToUnicodeString)(PUNICODE_STRING DestinationString, PANSI_STRING SourceString, BOOLEAN AllocateDestinationString) = NULL;
    VOID(WINAPI* m_RtlFreeUnicodeString)(PUNICODE_STRING UnicodeString) = NULL;
    NTSTATUS(WINAPI* m_LdrGetDllHandle)(LPVOID p1, LPVOID p2, PUNICODE_STRING ModuleName, HMODULE* pRet) = NULL;
    NTSTATUS(WINAPI* m_LdrLoadDll)(LPVOID p1, LPVOID p2, PUNICODE_STRING LibFileName, HMODULE* pRet) = NULL;
    NTSTATUS(WINAPI* m_LdrGetProcedureAddress)(HMODULE hModule, PANSI_STRING ProcName, LPVOID p3, FARPROC* pRet) = NULL;

    static bool Init(HANDLE hDllHandle, APITool* theApi, bool* isRepair) {
        //L"ntdll.dll"
        DWORD64 ntdll_Str[] = { 0x006C00640074006E,0x006C0064002E006C ,0x000000000000006C };
        DWORD64 LdrGetDllHandle_Str[] = { 0x6C4474654772644C,0x00656C646E61486C };
        DWORD64 LdrLoadDll_Str[] = { 0x4464616F4C72644C ,0x0000000000006C6C };
        DWORD64 LdrGetProcedureAddress_Str[] = { 0x725074654772644C,0x416572756465636F,0x0000737365726464 };
        DWORD64 RtlAnsiStringToUnicodeString_Str[] = { 0x5369736E416C7452,0x556F54676E697274 ,0x745365646F63696E ,0x00000000676E6972 };
        DWORD64 RtlFreeUnicodeString_Str[] = { 0x55656572466C7452,0x745365646F63696E,0x00000000676E6972 };

        *isRepair = true;
        theApi->m_RtlAnsiStringToUnicodeString = NULL;
        theApi->m_RtlFreeUnicodeString = NULL;
        theApi->m_LdrGetDllHandle = NULL;
        theApi->m_LdrLoadDll = NULL;
        theApi->m_LdrGetProcedureAddress = NULL;


        LPVOID pPeb = GetPEB();
        if (pPeb != NULL) {
            //查找NTDLL基地址
            //顺便查找是否需要修复DLL(查找PE链上是否有该模块)
            HMODULE ntDllHandle = NULL;

            PEB_LDR_DATA* pPebLdr = (PEB_LDR_DATA*)((PEB*)pPeb)->Ldr;
            if (pPebLdr != NULL) {
                LDR_DATA_TABLE_ENTRY* pLdrDataHeader = (LDR_DATA_TABLE_ENTRY*)pPebLdr->InLoadOrderModuleList.Flink;
                LDR_DATA_TABLE_ENTRY* pLdrDataTail = pLdrDataHeader;
                if (pLdrDataHeader != NULL) {
                    do {
                        WCHAR* dllName = (WCHAR*)pLdrDataHeader->BaseDllName.Buffer;
                        USHORT dllNameLen = pLdrDataHeader->BaseDllName.Length;
                        //判断模块链上是否有该地址
                        if (isRepair && (HANDLE)(pLdrDataHeader->DllBase) == hDllHandle)
                            *isRepair = false;
                        //查找导出函数
                        if (dllName != NULL && dllNameLen > 0 && String::wcscmp(dllName, (PCWSTR)&ntdll_Str) == 0) {
                            ntDllHandle = (HMODULE)((PIMAGE_DOS_HEADER)pLdrDataHeader->DllBase);
                        }
                        pLdrDataHeader = (LDR_DATA_TABLE_ENTRY*)pLdrDataHeader->InLoadOrderLinks.Flink;
                    } while (pLdrDataHeader != pLdrDataTail);
                }
            }
            //从NTDLL查找LdrLoadDll,LdrGetDllHandle,LdrGetProcedureAddress三个导出函数
            if (ntDllHandle != NULL) {
                PIMAGE_DOS_HEADER pImg_DOS_Header = (PIMAGE_DOS_HEADER)ntDllHandle;
                PIMAGE_NT_HEADERS pImg_NT_Header = (PIMAGE_NT_HEADERS)RVA_TO_VA(ntDllHandle, pImg_DOS_Header->e_lfanew);
                PIMAGE_EXPORT_DIRECTORY pImg_Export_Dir = (PIMAGE_EXPORT_DIRECTORY)RVA_TO_VA(ntDllHandle,
                    (PIMAGE_EXPORT_DIRECTORY)pImg_NT_Header->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

                DWORD nNoOfExports = pImg_Export_Dir->NumberOfNames;
                DWORD* nameRVAs = (DWORD*)RVA_TO_VA(ntDllHandle, pImg_Export_Dir->AddressOfNames);
                DWORD* funRVAs = (DWORD*)RVA_TO_VA(ntDllHandle, pImg_Export_Dir->AddressOfFunctions);
                WORD* OrdinalsRVAs = (WORD*)RVA_TO_VA(ntDllHandle, pImg_Export_Dir->AddressOfNameOrdinals);
                for (UINT i = 0; i < nNoOfExports; i++)
                {
                    char* name = (char*)((DWORD64)pImg_DOS_Header + nameRVAs[i]);
                    if (name != NULL) {
                        if (String::strcmp((LPCSTR)&LdrGetDllHandle_Str, name) == 0) {
                            *((LPVOID*)&(theApi->m_LdrGetDllHandle)) = (LPVOID)((UINT64)pImg_DOS_Header + funRVAs[OrdinalsRVAs[i]]);
                        }
                        else if (String::strcmp((LPCSTR)&LdrLoadDll_Str, name) == 0) {
                            *((LPVOID*)&(theApi->m_LdrLoadDll)) = (LPVOID)((UINT64)pImg_DOS_Header + funRVAs[OrdinalsRVAs[i]]);
                        }
                        else if (String::strcmp((LPCSTR)&LdrGetProcedureAddress_Str, name) == 0) {
                            *((LPVOID*)&(theApi->m_LdrGetProcedureAddress)) = (LPVOID)((UINT64)pImg_DOS_Header + funRVAs[OrdinalsRVAs[i]]);
                        }
                        else if (String::strcmp((LPCSTR)&RtlAnsiStringToUnicodeString_Str, name) == 0) {
                            *((LPVOID*)&(theApi->m_RtlAnsiStringToUnicodeString)) = (LPVOID)((UINT64)pImg_DOS_Header + funRVAs[OrdinalsRVAs[i]]);
                        }
                        else if (String::strcmp((LPCSTR)&RtlFreeUnicodeString_Str, name) == 0) {
                            *((LPVOID*)&(theApi->m_RtlFreeUnicodeString)) = (LPVOID)((UINT64)pImg_DOS_Header + funRVAs[OrdinalsRVAs[i]]);
                        }
                    }
                }
            }
        }
        if (theApi->m_LdrGetDllHandle && theApi->m_LdrLoadDll && theApi->m_LdrGetProcedureAddress && theApi->m_RtlAnsiStringToUnicodeString &&
            theApi->m_RtlFreeUnicodeString)
            return true;
        else
            return false;
    }

    HMODULE GetModuleHandleA(LPCSTR lpModuleName) {
        ANSI_STRING aStr;
        UNICODE_STRING uStr;
        HMODULE ret = NULL;
        char buf[1000];
        if (lpModuleName != NULL) {
            String::strcpy(buf, sizeof(buf), lpModuleName);
            aStr.Buffer = buf;
            aStr.Length = (USHORT)String::strlen(buf);
            aStr.MaximumLength = sizeof(buf);

            m_RtlAnsiStringToUnicodeString(&uStr, &aStr, true);
            m_LdrGetDllHandle(NULL, NULL, &uStr, &ret);
            m_RtlFreeUnicodeString(&uStr);
        }
        return ret;
    }
    HMODULE LoadLibraryA(_In_ LPCSTR lpLibFileName) {
        ANSI_STRING aStr;
        UNICODE_STRING uStr;
        HMODULE ret = NULL;
        char buf[1000];
        if (lpLibFileName != NULL) {
            String::strcpy(buf, sizeof(buf), lpLibFileName);
            aStr.Buffer = buf;
            aStr.Length = (USHORT)String::strlen(buf);
            aStr.MaximumLength = sizeof(buf);

            m_RtlAnsiStringToUnicodeString(&uStr, &aStr, true);
            m_LdrLoadDll(NULL, NULL, &uStr, &ret);
            m_RtlFreeUnicodeString(&uStr);
        }
        return ret;
    }
    FARPROC GetProcAddress(_In_ HMODULE hModule, _In_ LPCSTR lpProcName) {
        ANSI_STRING aStr;
        FARPROC ret = NULL;
        char buf[1000];
        if (lpProcName != NULL) {
            String::strcpy(buf, sizeof(buf), lpProcName);
            aStr.Buffer = buf;
            aStr.Length = (USHORT)String::strlen(buf);
            aStr.MaximumLength = sizeof(buf);

            m_LdrGetProcedureAddress(hModule, &aStr, NULL, &ret);
        }
        return ret;
    }
};

struct PETool {
    static bool isMemoryLoad;
    static bool isAppendModuleList;
    static LDR_DATA_TABLE_ENTRY ldrDataBuf;

    static bool IsPEFile(HANDLE hDllHandle) {
        bool ret = false;
        PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)hDllHandle;
        if (pDos_header->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pDos_header->e_lfanew);
            if (pOld_header->Signature == IMAGE_NT_SIGNATURE)
                ret = true;
        }
        return ret;
    }
    //修复重定位
    static bool PerformBaseRelocation(HANDLE hDllHandle, APITool* apiTool) {
        PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)hDllHandle;
        PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pDos_header->e_lfanew);
        DWORD64 locationDelta = ((DWORD64)hDllHandle) - pOld_header->OptionalHeader.ImageBase;

        PIMAGE_BASE_RELOCATION pRelocation = (PIMAGE_BASE_RELOCATION)(RVA_TO_VA(hDllHandle, pOld_header->OptionalHeader.DataDirectory[5].VirtualAddress));
        DWORD relocationSize = pOld_header->OptionalHeader.DataDirectory[5].Size;
        if (relocationSize > 0) {
            for (; pRelocation->VirtualAddress > 0;) {

                unsigned char* dest = (unsigned char*)hDllHandle + pRelocation->VirtualAddress;
                unsigned short* relInfo = (unsigned short*)((DWORD64)pRelocation + sizeof(IMAGE_BASE_RELOCATION));

                for (unsigned int j = 0; j < ((pRelocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2); j++) {
                    // the upper 4 bits define the type of relocation
                    int type = (relInfo[j] >> 12) & 0xf;
                    // the lower 12 bits define the offset
                    int offset = relInfo[j] & 0xfff;
                    if (IMAGE_REL_BASED_ABSOLUTE == type) {
                        // skip relocation
                    }
                    else if (IMAGE_REL_BASED_HIGHLOW == type) {
                        // change complete 32 bit address
                        DWORD* patchAddrHL = (DWORD*)(dest + offset);
                        *patchAddrHL += (DWORD)locationDelta;
                    }
#ifdef _WIN64
                    else if (IMAGE_REL_BASED_DIR64 == type) {
                        ULONGLONG* patchAddr64 = (ULONGLONG*)(dest + offset);
                        *patchAddr64 += (ULONGLONG)locationDelta;
                    }
#endif
                }
                pRelocation = (PIMAGE_BASE_RELOCATION)(((char*)pRelocation) + pRelocation->SizeOfBlock);
            }
        }
        return true;
    }
    //修复导入表
    static bool BuildImportTable(HANDLE hDllHandle, APITool* apiTool) {

        PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)hDllHandle;
        PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pDos_header->e_lfanew);
        PIMAGE_IMPORT_DESCRIPTOR pImport = (PIMAGE_IMPORT_DESCRIPTOR)(RVA_TO_VA(hDllHandle, pOld_header->OptionalHeader.DataDirectory[1].VirtualAddress));
        DWORD importSize = pOld_header->OptionalHeader.DataDirectory[1].Size;
        bool ret = true;
        for (unsigned int i = 0; i < importSize && pImport[i].Name != 0; i++) {
            char* dllName = (PCHAR)RVA_TO_VA(hDllHandle, pImport[i].Name);
            HMODULE hDll = apiTool->LoadLibraryA(dllName);
            if (hDll == NULL) {
                ret = false;
                break;
            }
            else {
                uintptr_t* thunkRef = NULL;
                FARPROC* funcRef = NULL;
                if (pImport[i].OriginalFirstThunk) {
                    thunkRef = (uintptr_t*)(RVA_TO_VA(hDllHandle, pImport[i].OriginalFirstThunk));
                    funcRef = (FARPROC*)(RVA_TO_VA(hDllHandle, pImport[i].FirstThunk));
                }
                else {
                    // no hint table
                    thunkRef = (uintptr_t*)(RVA_TO_VA(hDllHandle, pImport[i].FirstThunk));
                    funcRef = (FARPROC*)(RVA_TO_VA(hDllHandle, pImport[i].FirstThunk));
                }
                for (; *thunkRef; thunkRef++, funcRef++) {
                    if (IMAGE_SNAP_BY_ORDINAL(*thunkRef)) {
                        *funcRef = apiTool->GetProcAddress(hDll, (LPCSTR)IMAGE_ORDINAL(*thunkRef));
                    }
                    else {
                        PIMAGE_IMPORT_BY_NAME thunkData = (PIMAGE_IMPORT_BY_NAME)(RVA_TO_VA(hDllHandle, (*thunkRef)));
                        *funcRef = apiTool->GetProcAddress(hDll, (LPCSTR)&thunkData->Name);
                    }
                    if (*funcRef == NULL) {
                        ret = false;
                        break;
                    }
                }
            }
        }
        return ret;
    }

    static bool AppendToModuleList(HANDLE hDllHandle) {
        if (isAppendModuleList)
            return true;
        else {
            PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)hDllHandle;
            PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pDos_header->e_lfanew);

            PVOID pPeb = GetPEB();
            if (pPeb != NULL) {
                PIMAGE_EXPORT_DIRECTORY pExport = (PIMAGE_EXPORT_DIRECTORY)(RVA_TO_VA(hDllHandle, pOld_header->OptionalHeader.DataDirectory[1].VirtualAddress));

                ldrDataBuf.BaseDllName.Buffer = RVA_TO_VA(hDllHandle, pExport->Name);
                ldrDataBuf.BaseDllName.Length = (WORD)String::strlen((char*)ldrDataBuf.BaseDllName.Buffer);
                ldrDataBuf.BaseDllName.MaximumLength = ldrDataBuf.BaseDllName.Length + 1;


                ldrDataBuf.CheckSum = pOld_header->OptionalHeader.CheckSum;
                ldrDataBuf.ContextInformation = 0;
                ldrDataBuf.DllBase = (LPVOID_TYPE)hDllHandle;
                ldrDataBuf.dummy01 = 0;
                ldrDataBuf.EntryPoint = 0;
                ldrDataBuf.Flags = 0;

                PEB_LDR_DATA* pPebLdr = (PEB_LDR_DATA*)((PEB*)pPeb)->Ldr;


                ldrDataBuf.InLoadOrderLinks.Blink = pPebLdr->InLoadOrderModuleList.Flink;
                ((LIST_ENTRY_T*)pPebLdr->InLoadOrderModuleList.Flink)->Flink = (LPVOID_TYPE)&ldrDataBuf;
                ldrDataBuf.InLoadOrderLinks.Flink = ((LIST_ENTRY_T*)pPebLdr->InLoadOrderModuleList.Flink)->Flink;
                ((LIST_ENTRY_T*)((LIST_ENTRY_T*)pPebLdr->InLoadOrderModuleList.Flink)->Flink)->Blink = (LPVOID_TYPE)&ldrDataBuf;


                ldrDataBuf.InMemoryOrderLinks.Blink = pPebLdr->InMemoryOrderModuleList.Flink;
                ((LIST_ENTRY_T*)pPebLdr->InMemoryOrderModuleList.Flink)->Flink = (LPVOID_TYPE)&ldrDataBuf;
                ldrDataBuf.InMemoryOrderLinks.Flink = ((LIST_ENTRY_T*)pPebLdr->InMemoryOrderModuleList.Flink)->Flink;
                ((LIST_ENTRY_T*)((LIST_ENTRY_T*)pPebLdr->InMemoryOrderModuleList.Flink)->Flink)->Blink = (LPVOID_TYPE)&ldrDataBuf;


                ldrDataBuf.InInitializationOrderLinks.Blink = pPebLdr->InInitializationOrderModuleList.Flink;
                ((LIST_ENTRY_T*)pPebLdr->InInitializationOrderModuleList.Flink)->Flink = (LPVOID_TYPE)&ldrDataBuf;
                ldrDataBuf.InInitializationOrderLinks.Flink = ((LIST_ENTRY_T*)pPebLdr->InInitializationOrderModuleList.Flink)->Flink;
                ((LIST_ENTRY_T*)((LIST_ENTRY_T*)pPebLdr->InInitializationOrderModuleList.Flink)->Flink)->Blink = (LPVOID_TYPE)&ldrDataBuf;
            }
            isAppendModuleList = true;
            return true;
        }
    }
    static bool RemoveToModuleList(HANDLE hDllHandle) {
        if (isAppendModuleList) {
            ((LIST_ENTRY_T*)ldrDataBuf.InLoadOrderLinks.Blink)->Flink = ldrDataBuf.InLoadOrderLinks.Flink;
            ((LIST_ENTRY_T*)ldrDataBuf.InLoadOrderLinks.Flink)->Blink = ldrDataBuf.InLoadOrderLinks.Blink;

            ((LIST_ENTRY_T*)ldrDataBuf.InMemoryOrderLinks.Blink)->Flink = ldrDataBuf.InMemoryOrderLinks.Flink;
            ((LIST_ENTRY_T*)ldrDataBuf.InMemoryOrderLinks.Flink)->Blink = ldrDataBuf.InMemoryOrderLinks.Blink;

            ((LIST_ENTRY_T*)ldrDataBuf.InInitializationOrderLinks.Blink)->Flink = ldrDataBuf.InInitializationOrderLinks.Flink;
            ((LIST_ENTRY_T*)ldrDataBuf.InInitializationOrderLinks.Flink)->Blink = ldrDataBuf.InInitializationOrderLinks.Blink;

            isAppendModuleList = false;
        }
        return true;
    }

    //调用TSL
    static bool ExecuteTLS(HANDLE hDllHandle, APITool* apiTool, DWORD dwReason, LPVOID lpreserved) {
        PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)hDllHandle;
        PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pDos_header->e_lfanew);
        //获取TLS并调用
        PIMAGE_TLS_DIRECTORY pTls = (PIMAGE_TLS_DIRECTORY)pOld_header->OptionalHeader.DataDirectory[9].VirtualAddress;
        DWORD tlsSize = pOld_header->OptionalHeader.DataDirectory[9].Size;
        int tlsNum = tlsSize / sizeof(IMAGE_TLS_DIRECTORY);
        typedef void (NTAPI* TLS_CALLBACK_TYPE)(PVOID DllHandle, DWORD Reason, PVOID Reserved);
        for (int i = 0; i < tlsNum; i++) {
            ((TLS_CALLBACK_TYPE)(pTls->AddressOfCallBacks))(hDllHandle, dwReason, lpreserved);
        }
        return true;
    }
};
bool PETool::isMemoryLoad = false;
bool PETool::isAppendModuleList = false;
LDR_DATA_TABLE_ENTRY PETool::ldrDataBuf = { 0 };

#ifdef _WIN64
extern"C" {
    void DllProcessAttach();
    void DllProcessDetach();
}
#else
__declspec(naked) void DllProcessAttach() {
    __asm {
        //判断ebp是否是堆栈地址
        //正常情况下ebp>esp并且ebp-esp<栈大小(默认10M),否则视为shellcode调用过来的
        cmp ebp,esp
        jng labPush
        mov eax, ebp
        sub eax, esp
        jns labStart
        cmp eax, 1024 * 1024 * 10;10M
        jna labStart
    labPush:
        push ebp
    labStart:
        call labCall;
    labCall:
        ;eax 当前函数地址, ecx PE文件头，edx
        pop eax

        mov ecx, eax
        and ecx, 0FFFFF000h
        labFindPE:
        cmp word ptr[ecx], 5A4Dh
        jnz labLoop

        mov edx, [ecx + 3Ch]
        add edx, ecx
        cmp edx, eax
        ja labLoop

        cmp dword ptr[edx],4550h
        jnz labLoop

        jmp labJmpEntry
    labLoop:
        sub ecx, 1000h
        jmp labFindPE

    labJmpEntry :
        mov edx, [edx + 28h]
        add edx, ecx

        pop eax
        push 0
        push 1
        push ecx
        push eax
        jmp edx
    }
}
__declspec(naked) void DllProcessDetach() {
    __asm {
        //判断ebp是否是堆栈地址
        //正常情况下ebp>esp并且ebp-esp<栈大小(默认10M),否则视为shellcode调用过来的
        cmp ebp, esp
        jng labPush
        mov eax, ebp
        sub eax, esp
        jns labStart
        cmp eax, 1024 * 1024 * 10; 10M
        jna labStart
    labPush :
        push ebp
    labStart :
        call labCall;
    labCall:
        ; eax 当前函数地址, ecx PE文件头，edx
        pop eax

        mov ecx, eax
        and ecx, 0FFFFF000h
    labFindPE:
        cmp word ptr[ecx], 5A4Dh
        jnz labLoop

        mov edx, [ecx + 3Ch]
        add edx, ecx
        cmp edx, eax
        ja labLoop

        cmp dword ptr[edx], 4550h
        jnz labLoop

        jmp labJmpEntry
    labLoop :
        sub ecx, 1000h
        jmp labFindPE

    labJmpEntry :
        mov edx, [edx + 28h]
        add edx, ecx

        pop eax
        push 0
        push 0
        push ecx
        push eax
        jmp edx
    }
}

#endif // _WIN64


PVOID GetExportAddress(HANDLE  hDllHandle, const char* exportName){
    PVOID ret = NULL;
    PIMAGE_DOS_HEADER pImg_DOS_Header = (PIMAGE_DOS_HEADER)hDllHandle;
    PIMAGE_NT_HEADERS pImg_NT_Header = (PIMAGE_NT_HEADERS)RVA_TO_VA(hDllHandle, pImg_DOS_Header->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY pImg_Export_Dir = (PIMAGE_EXPORT_DIRECTORY)RVA_TO_VA(hDllHandle,
        (PIMAGE_EXPORT_DIRECTORY)pImg_NT_Header->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    DWORD nNoOfExports = pImg_Export_Dir->NumberOfNames;
    DWORD* nameRVAs = (DWORD*)RVA_TO_VA(hDllHandle, pImg_Export_Dir->AddressOfNames);
    DWORD* funRVAs = (DWORD*)RVA_TO_VA(hDllHandle, pImg_Export_Dir->AddressOfFunctions);
    WORD* OrdinalsRVAs = (WORD*)RVA_TO_VA(hDllHandle, pImg_Export_Dir->AddressOfNameOrdinals);
    for (DWORD i = 0; i < nNoOfExports; i++)
    {
        char* name = (char*)RVA_TO_VA(hDllHandle, nameRVAs[i]);
        if (name != NULL) {
            if (String::strcmp(exportName, name) == 0) {
                ret = (PVOID)RVA_TO_VA(hDllHandle, funRVAs[OrdinalsRVAs[i]]);
                break;
            }
        }
    }
    return ret;
}

BOOL RepairDll(HANDLE  hDllHandle,APITool* pApiTool) {
    if (!PETool::PerformBaseRelocation(hDllHandle, pApiTool))
        return FALSE;
    if (!PETool::BuildImportTable(hDllHandle, pApiTool))
        return FALSE;

    //PETool::AppendToModuleList(hDllHandle);
    return TRUE;
}

extern"C" BOOL WINAPI Super_DllMainCRTStartup(
    HANDLE  hDllHandle,
    DWORD   dwReason,
    LPVOID  lpreserved
) {
    APITool apiTool;
    if (dwReason == 'GETE' && lpreserved != NULL && (*(char**)lpreserved) != NULL) {
        LPVOID address = GetExportAddress(hDllHandle, *(char**)lpreserved);
        if (address == NULL)
            return FALSE;
        else {
            *((LPVOID*)lpreserved) = address;
            return TRUE;
        }
    }else{
        if (dwReason == DLL_PROCESS_ATTACH && PETool::IsPEFile(hDllHandle)) {
            bool isRepair = true;
            if (!APITool::Init(hDllHandle, &apiTool, &isRepair))
                return FALSE;
            if (isRepair) {
                if (!RepairDll(hDllHandle, &apiTool) || !PETool::ExecuteTLS(hDllHandle, &apiTool, dwReason, lpreserved))
                    return FALSE;
            }
        }
        return _DllMainCRTStartup(hDllHandle, dwReason, lpreserved);
    }
}