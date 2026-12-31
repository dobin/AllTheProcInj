# 4. Thread execution hijacking

`OpenProcess` -> `VirtualAllocEx` -> `WriteProcessMemory` -> `VirtualProtectEx`
(RW -> RX) -> `OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
THREAD_SUSPEND_RESUME)` -> `SuspendThread` -> `GetThreadContext` -> overwrite
`RIP`/`RSP` -> `SetThreadContext` -> `ResumeThread`.

No remote thread is created and no APC is queued. The injector requests
`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (not `PROCESS_CREATE_THREAD`) and opens
the target thread with `THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
THREAD_SUSPEND_RESUME`.

## Mechanism

1. Save the target thread's original `CONTEXT` (prefer `CONTEXT_ALL`, fall back
   to `CONTEXT_FULL`). The original context is written into the target process
   for later restoration.
2. Build a crafted remote stack whose initial `RSP` is 16-byte aligned minus 8
   (normal x64 function-entry alignment after a `call`), with the restore stub
   address at `[RSP]` as the return address.
3. Set the thread context to `RIP = staged shellcode`, `RSP = crafted stack`,
   and `ResumeThread`. Returning shellcode executes `ret` into the restore stub.
4. The restore stub writes a completion marker into remote memory and calls
   `ntdll!NtContinue(saved_CONTEXT, FALSE)`. That restores the original
   registers/flags/`RIP`/`RSP`, so the hijacked thread resumes where it was
   suspended. The injector polls the marker, waits a short settle window, then
   frees the remote allocations.
5. `exit_error` never returns, so for that payload the injector waits for the
   target process to exit with code 42 and verifies it.

Because `SetThreadContext` cannot express a normal x64 call frame on its own
(volatile register values, shadow space, and a safe return address), the crafted
stack plus restore stub handles stack alignment and context restoration. The
shellcode entry has normal x64 function-entry `RSP % 16 == 8` alignment.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Access rights: same-user running PID with `PROCESS_VM_OPERATION |
     PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
     SYNCHRONIZE`, and a target thread openable with `THREAD_GET_CONTEXT |
     THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME`.
   - The target must already have a **non-suspended, non-terminated thread that
     can be suspended safely and redirected without deadlocking the process**
     (for example an idle worker/waiting thread). Arbitrary real processes do
     not automatically have a safe thread to hijack.
   - The injector resolves the target's `ntdll.dll` base from a module snapshot
     and computes `ntdll!NtContinue` from the local ntdll export offset so the
     restore stub can call it. Both processes must run the same Windows build
     (`ntdll.dll` version).
2. **What the lab victim implements (test harness only)**
   - The self-spawned victim is `app.exe --victim --victim-wait MS
     --victim-mode threads|sleep`.
   - `--victim-mode threads` (default) creates an extra idle worker thread
     looping in 50 ms `Sleep` slices and names it `procinj-hijack-worker` via
     `SetThreadDescription`. The injector prefers this named worker (and falls
     back to any non-main thread) as the hijack target. This extra thread is
     purely a lab precondition and must not be assumed of a real target.
   - `--victim-mode sleep` creates no extra thread; the main sleeping thread is
     the hijack target.
3. **Real-target selection, validation, and failure**
   - Use `--pid PID` for an existing process and `--thread-id TID` to pick a
     known idle/waiting thread. Without `--thread-id`, the injector enumerates
     target threads with `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)`,
     skips `THREAD_ENTRY_SUSPENDED` entries, and uses
     `NtQueryInformationThread(ThreadIsTerminated)` /
     `NtQueryInformationThread(ThreadSuspendCount)` when available to reject
     terminated or already-suspended threads. It prints the candidate list and
     selects the first usable thread, warning that remote thread safety cannot
     be proven.
   - With an explicit `--thread-id`, a missing, terminated, suspended, or
     inaccessible thread fails immediately. `SuspendThread` must return previous
     suspend count 0; a nonzero count is refused and the injector's extra
     suspend increment is undone.
   - Verifiable payloads fail gracefully on `--timeout` if the selected thread
     cannot execute the payload. `print_message` on an existing `--pid` target
     has no observable in-process artifact, so use `create_temp_file` to verify
     a real target.
4. **Cleanup and restoration**
   - The remote restore stub calls `NtContinue` with the saved original
     `CONTEXT`, restoring the hijacked thread's original register state.
   - If the injector aborts while the thread is still suspended (for example a
     failed `SetThreadContext` or `ResumeThread`), it restores the original
     context with `SetThreadContext` and resumes the thread before cleanup.
   - Remote shellcode/context/stack/stub allocations are freed after the
     completion marker is observed and `NtContinue` has had a settle window
     (`RESTORE_SETTLE_MS`). If the marker is never observed after resume and an
     existing target is still alive, the allocations are intentionally left in
     place rather than freed out from under a thread that may still reference
     them; this is reported in the trace. Process exit frees them with the
     process.
   - Spawned victims are terminated unless `--keep-victim` is given. Existing
     `--pid` targets are never terminated; `exit_error` is only used on
     self-spawned victims.

## Payload verification

By default the injector spawns its own benign victim process, injects into it
by PID, and waits for the hijack side effect. Output handles are inherited by
the victim so the test shellcodes in `~/repos/Mutagen-ICE/data/shellcodes` can
be observed end to end:

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout; remote completion marker confirms shellcode returned and the thread was restored |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists after the completion marker |
| `exit_error` | victim exits with code `42` (waited up to `--timeout`) |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single executable.
Use `--shellcode FILE` to inject an arbitrary raw returning shellcode file, and
`--pid PID` to target an already-running process.

## Build

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
```

`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Test with exec.sh (remote Windows VM)

Run tests sequentially (`exec.sh` shares `C:\lab\in` and `C:\lab\out`):

```sh
make test                  # print_message, create_temp_file, exit_error
make test-print            # or individually
make test-temp
make test-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --victim-mode sleep" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --thread-id TID" ../../exec.sh
```

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for shellcode completion / verification (default 5000)
--thread-id TID        hijack this specific target thread
--victim-mode MODE     threads | sleep (for --victim or the spawned victim)
--rwx                  allocate PAGE_EXECUTE_READWRITE instead of RW -> RX
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout (PID, required precondition, victim mode /
real-target note, remote `NtContinue` resolution, target thread and context,
allocations, `SuspendThread`/`GetThreadContext`/`SetThreadContext`/
`ResumeThread`, original/new `RIP`/`RSP`, restore marker, verification result,
cleanup).

## Notes / limitations

- `SetThreadContext` and cross-process thread suspend/resume are high-signal
  telemetry (`SetThreadContext` emits ETW, suspension is visible). Target
  selection matters: suspending a thread that holds a lock or is in a sensitive
  state can deadlock or destabilize the target.
- The restore stub depends on the target's `ntdll!NtContinue` address derived
  from the local ntdll export offset; mismatched ntdll builds between injector
  and target will make restoration fail.
- x64 caveats: the crafted remote stack must preserve 16-byte call-boundary
  alignment with 32 bytes of shadow space for the restore stub's `NtContinue`
  call. Shellcode must preserve non-volatile registers and return via `ret` for
  context restoration to run.
- Tested on the lab Windows 11 VM with the three embedded shellcodes; Wine is
  not a reliable environment for cross-process `SetThreadContext`/`NtContinue`
  restoration.
