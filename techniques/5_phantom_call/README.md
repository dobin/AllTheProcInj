# 5. Phantom Call / `RtlRemoteCall`

`OpenProcess` -> `VirtualAllocEx` -> `WriteProcessMemory` -> `VirtualProtectEx`
(RW -> RX) -> `OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
THREAD_SUSPEND_RESUME)` -> `SuspendThread` -> `GetThreadContext` -> craft a
remote x64 call frame and redirect execution -> `ResumeThread`.

No remote thread is created and no APC is queued. The injector requests
`PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (not `PROCESS_CREATE_THREAD`). The
payload runs on an attacker-allocated remote stack, and the hijacked thread is
restored through `ntdll!NtContinue` with the saved original `CONTEXT`.

Two trigger variants are implemented:

- `--mode phantom` (default): thread context hijack onto a crafted remote stack
  with a valid x64 call frame. A remote callsite stub executes a real `call` to
  the staged payload; the restore stub writes a completion marker and calls
  `NtContinue`.
- `--mode rtlremotecall` (or `--rtlremotecall`): weaponized
  `ntdll!RtlRemoteCall`. The injector stages a buffer containing restore
  `CONTEXT` + `NtContinue` + function pointer + arguments + crafted stack top,
  then calls `RtlRemoteCall(Process, Thread, CallSite, 1, &buffer_ptr, TRUE,
  TRUE)`. With `PassContext=TRUE`, `RtlRemoteCall` passes the first argument in
  `R12`; the callsite stub reads the buffer, switches to the crafted stack,
  calls the payload, writes the completion marker, and calls `NtContinue`.

## Mechanism

1. Save the target thread's original `CONTEXT` (prefer `CONTEXT_ALL`, fall back
   to `CONTEXT_FULL`). The original context is written into the target process
   for the restore path.
2. Allocate a 64 KiB remote stack and build a valid x64 call frame:
   - `call_rsp` is **16-byte aligned** at the call boundary;
   - the payload enters with `RSP = call_rsp - 8` (`RSP % 16 == 8`, the normal
     x64 function-entry alignment after a `call`);
   - `[call_rsp, call_rsp + 0x20)` is the 32-byte shadow/home space;
   - the 5th/6th arguments are placed at `call_rsp + 0x20` / `call_rsp + 0x28`,
     which the callee sees at `[RSP + 0x28]` / `[RSP + 0x30]`;
   - the first four arguments are placed in `RCX/RDX/R8/R9` for the phantom
     callsite (or loaded from the `RtlRemoteCall` buffer).
3. **Phantom mode:** a remote callsite stub is entered via `SetThreadContext`
   with `RIP = callsite`, `RSP = call_rsp`, and `RCX/RDX/R8/R9 = 1..4`. The stub
   executes `call payload`; when the payload returns with `ret`, `RSP` is back at
   the 16-byte-aligned call boundary and the stub jumps to the restore stub. The
   restore stub writes a completion marker and calls
   `ntdll!NtContinue(saved_CONTEXT, FALSE)`.
4. **`RtlRemoteCall` mode:** the injector suspends the thread itself, captures
   the restore context, stages the weaponized buffer and callsite stub, and
   invokes `RtlRemoteCall(..., ArgumentCount=1, PassContext=TRUE,
   AlreadySuspended=TRUE)`. `RtlRemoteCall` writes a copy of the thread context
   onto the target's original stack, sets `R12` to the buffer pointer and
   `RIP` to the callsite, and leaves the thread suspended because
   `AlreadySuspended=TRUE`. The injector then calls `ResumeThread`. The callsite
   reloads the buffer address independently after the payload returns so the
   restore path does not depend on payload register preservation, writes the
   completion marker, and calls `NtContinue`.
5. `exit_error` never returns, so for that payload the injector waits for the
   target process to exit with code 42 and verifies it.

The payload shellcodes in `~/repos/Mutagen-ICE/data/shellcodes` require the
normal x64 entry alignment and a valid return address for clean `ret` handling.
The crafted frame provides both. `RtlRemoteCall` x64 accepts at most four
direct arguments and checks `LdrControlFlowGuardEnforced()`; targets with
Control Flow Guard enforced receive `STATUS_NOT_SUPPORTED` (`0xC0000002`) and
the injector reports that `--mode phantom` should be used instead.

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
   - Both processes must run the same Windows build (`ntdll.dll` version) because
     the injector computes the target's `ntdll!NtContinue` from the local ntdll
     export offset.
   - `--mode rtlremotecall` additionally requires that the target does **not**
     have Control Flow Guard enforced; otherwise `RtlRemoteCall` returns
     `STATUS_NOT_SUPPORTED`. The process must also export/contain
     `ntdll!RtlRemoteCall` (present on tested Windows 11 23H2 build 22631).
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
   - The lab victim has no CFG enabled, so `--mode rtlremotecall` succeeds
     against it.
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
   - For `rtlremotecall`, the `RtlRemoteCall` status is checked and reported;
     `0xC0000002` is diagnosed as CFG-enforced target, `0xC000000D` as an
     argument-count violation.
   - Verifiable payloads fail gracefully on `--timeout` if the selected thread
     cannot execute the payload. `print_message` on an existing `--pid` target
     has no observable in-process artifact, so use `create_temp_file` to verify
     a real target.
4. **Cleanup and restoration**
   - The remote restore path calls `NtContinue` with the saved original
     `CONTEXT`, restoring the hijacked thread's original register state.
   - If the injector aborts while the thread is still suspended (for example a
     failed `SetThreadContext`, failed `RtlRemoteCall`, or failed
     `ResumeThread`), it restores the original context with `SetThreadContext`
     and resumes the thread before cleanup.
   - Remote shellcode/context/buffer/stack/stub allocations are freed after the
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

Both `--mode phantom` and `--mode rtlremotecall` were verified on the lab
Windows 11 23H2 VM for all three payloads, plus `--victim-mode sleep` for the
phantom path. The three `.bin` files are embedded into `app.exe` at build time
(generated `embedded_shellcodes.h`), because `exec.sh` only uploads the single
executable. Use `--shellcode FILE` to inject an arbitrary raw returning
shellcode file, and `--pid PID` to target an already-running process.

## Build

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
```

`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Test with exec.sh (remote Windows VM)

Run tests sequentially (`exec.sh` shares `C:\lab\in` and `C:\lab\out`):

```sh
make test                  # phantom: print_message, create_temp_file, exit_error
make test-print            # or individually
make test-temp
make test-exit
make test-rtl              # rtlremotecall: all three payloads
make test-rtl-print        # or individually
make test-rtl-temp
make test-rtl-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--mode rtlremotecall --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--victim-mode sleep --payload create_temp_file" ../../exec.sh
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
--mode MODE            phantom (default) | rtlremotecall
--rtlremotecall        shorthand for --mode rtlremotecall
--rwx                  allocate PAGE_EXECUTE_READWRITE instead of RW -> RX
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout (PID, required precondition, victim mode /
real-target note, remote `NtContinue` resolution, target thread and context,
allocations, crafted call frame / shadow space / stack args, callsite and
restore stubs, `SuspendThread`/`GetThreadContext`/`SetThreadContext`/
`ResumeThread` or `RtlRemoteCall` status, original/new `RIP`/`RSP`, restore
marker, verification result, cleanup).

## Notes / limitations

- `SetThreadContext`, cross-process thread suspend/resume, and
  `NtContinue`/`RtlRemoteCall` are high-signal telemetry. Target selection
  matters: suspending a thread that holds a lock or is in a sensitive state can
  deadlock or destabilize the target.
- The restore path depends on the target's `ntdll!NtContinue` address derived
  from the local ntdll export offset; mismatched ntdll builds between injector
  and target will make restoration fail. `RtlRemoteCall` is likewise
  version-specific and is rejected by CFG-enforced targets.
- Stack alignment mistakes crash targets (e.g. `MOVDQA` faults in
  `ucrtbase`). The injector keeps `call_rsp` 16-byte aligned, gives the payload
  `RSP % 16 == 8` at entry, and reserves 32 bytes of shadow space plus stack
  args in the crafted stack.
- The payload must preserve non-volatile registers (and return via `ret` for
  non-`exit_error` payloads) so the restore path can run. In
  `rtlremotecall` mode the callsite reloads its buffer address independently
  after the call so the restore path does not depend on register preservation.
- Tested on the lab Windows 11 23H2 VM (build 22631) with the three embedded
  shellcodes in both modes; Wine is not a reliable environment for
  cross-process `SetThreadContext`/`NtContinue`/`RtlRemoteCall` restoration.
