.CODE
 
GetPEB PROC
    mov rax,gs:[60h]
    ret
GetPEB ENDP

DllProcessAttach PROC
    call labCall;
labCall:
;rax 当前函数地址,rcx PE文件头,rdx
    pop rax

    mov rcx,rax
    and rcx,0FFFFFFFFFFFFF000h
labFindPE:
    cmp word ptr[rcx],5A4Dh
    jnz labLoop

    mov edx,dword ptr[rcx+3Ch]
    add rdx,rcx
    cmp rdx,rax
    ja labLoop

    cmp dword ptr[rdx],4550h
    jnz labLoop

    jmp labJmpEntry
labLoop:
    sub rcx,1000h
    jmp labFindPE

labJmpEntry:
    mov edx,[rdx+28h]
    add rdx,rcx

    mov rax,rdx
    mov rdx,1
    mov r8,0
    jmp rax
DllProcessAttach ENDP


DllProcessDetach PROC
    call labCall;
labCall:
;rax 当前函数地址,rcx PE文件头,rdx
    pop rax

    mov rcx,rax
    and rcx,0FFFFFFFFFFFFF000h
labFindPE:
    cmp word ptr[rcx],5A4Dh
    jnz labLoop

    mov edx,dword ptr[rcx+3Ch]
    add rdx,rcx
    cmp rdx,rax
    ja labLoop

    cmp dword ptr[rdx],4550h
    jnz labLoop

    jmp labJmpEntry
labLoop:
    sub rcx,1000h
    jmp labFindPE

labJmpEntry:
    mov edx,[rdx+28h]
    add rdx,rcx

    mov rax,rdx
    mov rdx,0
    mov r8,0
    jmp rax
DllProcessDetach ENDP

END