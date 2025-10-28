// Test.cpp : 此文件包含 "main" 函数。程序执行将在此处开始并结束。
//

#include <iostream>
#include <fstream>
#include <Windows.h>


int LoadPEFileToBuf(const char* peFile, char* buf, DWORD size)
{
	int ret = 0;
	HANDLE peHandle = CreateFileA(peFile, GENERIC_READ, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (peHandle != INVALID_HANDLE_VALUE)
	{
		HANDLE mapHandle = CreateFileMappingA(peHandle, NULL, PAGE_READONLY, 0, 0, NULL);
		if (mapHandle != NULL)
		{
			char* peBase = (char*)MapViewOfFile(mapHandle, FILE_MAP_READ, 0, 0, 0);
			if (peBase != NULL)
			{
				PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)peBase;
				PIMAGE_NT_HEADERS pNt_Header = (PIMAGE_NT_HEADERS)(peBase + pDos_header->e_lfanew);
				if (pDos_header->e_magic == IMAGE_DOS_SIGNATURE && pNt_Header->Signature == IMAGE_NT_SIGNATURE)
				{
					ret = pNt_Header->OptionalHeader.SizeOfImage;

					if (buf != NULL && size >= pNt_Header->OptionalHeader.SizeOfImage)
					{
						memcpy(buf, peBase, pNt_Header->OptionalHeader.SizeOfHeaders);

						PIMAGE_SECTION_HEADER pSectionHeader = (PIMAGE_SECTION_HEADER)((char*)pNt_Header + sizeof(IMAGE_NT_HEADERS));
						for (int i = 0; i < pNt_Header->FileHeader.NumberOfSections; i++) {
							memcpy(buf + pSectionHeader[i].VirtualAddress, peBase + pSectionHeader[i].PointerToRawData, pSectionHeader[i].SizeOfRawData);
						}
					}
				}
				UnmapViewOfFile(pNt_Header);
			}
			CloseHandle(mapHandle);
		}
		CloseHandle(peHandle);
	}
	return ret;
}

typedef BOOL(WINAPI* DllEntryProc_TYPE)(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved);
BOOL WINAPI _Super_DllMainCRTStartup(
	HANDLE  hDllHandle,
	DWORD   dwReason,
	LPVOID  lpreserved
);

int main()
{
#ifdef _DEBUG
#ifdef _WIN64
	const char* fileName = "D:\\Projects\\VS2022\\Project\\MemoryDLL\\x64\\Debug\\dllDemo.dll";
#else
	const char* fileName = "D:\\Projects\\VS2022\\Project\\MemoryDLL\\Debug\\dllDemo.dll";
#endif // _WIN64
#else
#ifdef _WIN64
	const char* fileName = "D:\\Projects\\VS2022\\Project\\MemoryDLL\\x64\\Release\\dllDemo.dll";
#else
	const char* fileName = "D:\\Projects\\VS2022\\Project\\MemoryDLL\\Release\\dllDemo.dll";
#endif // _WIN64
#endif // DEBUG
	int size = LoadPEFileToBuf(fileName, NULL, 0);
	if(size == 0)
		std::cout << "文件" << fileName << " 不存在\n";
	else {
		PBYTE lpBuf = (PBYTE)VirtualAlloc(NULL, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
		if (lpBuf != NULL) {
			LoadPEFileToBuf(fileName, (char*)lpBuf, size);

			PIMAGE_DOS_HEADER pDos_header = (PIMAGE_DOS_HEADER)lpBuf;
			PIMAGE_NT_HEADERS pOld_header = (PIMAGE_NT_HEADERS)(lpBuf + pDos_header->e_lfanew);
			DllEntryProc_TYPE entryPoint = (DllEntryProc_TYPE)(lpBuf + pOld_header->OptionalHeader.AddressOfEntryPoint);

			//MessageBoxA(NULL, "1111111111", "22222", MB_OK);
			//entryPoint((HINSTANCE)lpBuf, 1, NULL);

			PVOID DllProcessAttach = (char*)"DllProcessAttach";
			BOOL ret = entryPoint((HINSTANCE)lpBuf, 'GETE', &DllProcessAttach);
			if(!ret)
				std::cout << "Get Export Methon DllProcessAttach fail.\n";
			else {
				MessageBoxA(NULL, "1111111111", "22222", MB_OK);
				((void(*)())DllProcessAttach)();
			}
		}
	}
}