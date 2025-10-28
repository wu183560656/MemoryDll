#MemoryDLL

​	lib项目只支持Release模式编译

​	DLL项目需要添加预编译

```c++
//禁用安全检查
#ifdef _WIN64
#pragma comment(lib,"../DLLCRTLib_x64.lib")
#pragma comment(linker,"/entry:Super_DllMainCRTStartup")

#else
#pragma comment(lib,"../DLLCRTLib_x86.lib")
#pragma comment(linker,"/entry:Super_DllMainCRTStartup@12")
#endif // _WIN64
```



#2020-8-8添加

1.添加方法

```c++
void DllProcessAttach();//以DLL_PROCESS_ATTACH参数调用DllEntryPoint
void DllProcessDetach();//以DLL_PROCESS_DETACH参数调用DllEntryPoint
```

2.DllEntryPoint添加功能当参数(dwReason=’GETE‘ && lpReserved=char**)时返回当前DLL导出表地址(返回到lpReserved)
