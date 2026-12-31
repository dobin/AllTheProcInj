# 6. Waiting Thread Hijacking (WTH)

`OpenProcess` -> `NtQuerySystemInformation(SystemProcessInformation)` ->
`OpenThread(THREAD_GET_CONTEXT)` -> `GetThreadContext` ->
`ReadProcessMemory([RSP])` -> validate return target ->
`VirtualAllocEx` + `WriteProcessMemory` (stub + payload) ->
`VirtualProtectEx` (RW -> RX) ->
`WriteProcessMemory(stack return slot)` -> wait for the waiting thread to
return from its wait naturally.

No remote thread is created, no APC is queued, and no
`SuspendThread`/`ResumeThread` or `SetThreadContext` API is used. The injector
opens the target process with `PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (not
`PROCESS_CREATE_THREAD`) and the target thread with **only**
`THREAD_GET_CONTEXT` (not `THREAD_SET_CONTEXT`, not `THREAD_SUSPEND_RESUME`).

## Mechanism

1. Query `NtQuerySystemInformation(SystemProcessInformation)` to enumerate
   the target process's threads and find a suitable thread:
   - default `--wait-reason queue`: `ThreadState == Waiting` (5) and
     `WaitReason == WrQueue` (15), the wait reason used by
     `GetQueuedCompletionStatus` -> `NtRemoveIoCompletion` and by thread-pool
     workers in `NtWaitForWorkViaWorkerFactory` (`TppWorkerThread`);
   - `--wait-reason any`: any `Waiting` thread.
2. For each candidate, open the thread with `THREAD_GET_CONTEXT` only and call
   `GetThreadContext`. In a syscall wait the thread's `RSP` points at the top
   of the syscall wrapper's stack where the return address was pushed by the
   caller: `ReadProcessMemory([RSP])` yields that original return address.
3. Validate the return address lies inside a loaded module and that the module
   is one of `ntdll.dll`, `kernel32.dll`, or `kernelbase.dll`. Candidates
   outside those modules (or with invalid `RSP`/unreadable stack) are rejected.
   When both an ntdll return target (`TppWorkerThread`) and a
   kernelbase/kernel32 return target (`GetQueuedCompletionStatus`) are
   present, the injector prefers the kernelbase/kernel32 candidate and keeps
   the ntdll candidate as a fallback.
4. Allocate a separate 4 KiB RW page for the completion marker and a RW (or
   `--rwx` RWX) blob for the stub + payload. The blob layout is:

   ```
   [blob+0x00] saved original return address (8 bytes)
   [blob+0x10] stub code:
                 pushfq
                 push rax..r15           ; save all 16 GPRs in the payload's stack frame
                 sub rsp, 0x20           ; keep pre-call RSP % 16 == 8
                 call payload            ; payload enters with RSP % 16 == 0
                 mov rax, marker_addr    ; RAX is already saved on the stack
                 mov dword [rax], WTH_MARKER
                 add rsp, 0x20
                 pop r15..rax
                 popfq
                 jmp qword ptr [blob+0x00]   ; original return target
   [blob+..]   embedded payload
   ```

   The payload is called with a 16-byte-aligned entry stack, matching the
   Mutagen-ICE shellcodes' convention (they subtract a multiple of 16 before
   calling WinAPI, so the WinAPI callees see the standard `RSP % 16 == 8`).
   The 0x20 bytes below the saved registers provide shadow space. The marker
   write uses `RAX` after the payload returns and does not modify `RFLAGS`.
5. Default protection transition is `RW -> RX` on the blob via
   `VirtualProtectEx`. `--rwx` allocates the blob `PAGE_EXECUTE_READWRITE`
   instead.
6. Re-read the stack return slot and verify it still holds the original return
   address, then overwrite that slot with the stub entry (`blob+0x10`) using
   `WriteProcessMemory`. The thread is never suspended.
7. Wait for the waiting thread to return from its wait. When the syscall
   wrapper executes `ret`, it pops the overwritten address and enters the stub.
   After the payload returns, the stub writes the completion marker, restores
   GPRs and `RFLAGS`, and jumps to the original return address so the thread
   resumes its normal work. The injector polls the marker, waits a settle window
   (`RESTORE_SETTLE_MS`), and frees its remote allocations. `exit_error` calls
   `ExitProcess(42)` and never returns, so for that payload the injector waits
   for the target to exit with code 42 instead of a marker.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Same-user running x64 process with access rights `PROCESS_VM_OPERATION |
     PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
     SYNCHRONIZE`, plus `THREAD_GET_CONTEXT` on the target thread (no
     `THREAD_SET_CONTEXT` / `THREAD_SUSPEND_RESUME`).
   - The target must already have a **waiting thread whose top-of-stack return
     address is in `ntdll.dll`, `kernel32.dll`, or `kernelbase.dll`**. With the
     default `--wait-reason queue` this means a thread in `Waiting` state with
     `WaitReason == WrQueue` (typical of `GetQueuedCompletionStatus` or a
     thread-pool worker in `NtWaitForWorkViaWorkerFactory`). Arbitrary real
     processes do not automatically have a usable waiting thread in the
     expected state.
   - The waiting thread must **return from its wait on its own** after the
     stack return address is overwritten; otherwise the payload never runs and
     the injector times out (then restores the original return address).
   - Because the thread is not suspended while its stack is sampled and
     patched, a thread that wakes in the tiny window between
     `GetThreadContext`/`ReadProcessMemory` and `WriteProcessMemory` can race
     with the patch. The injector re-reads the stack slot immediately before
     patching and aborts if it no longer holds the expected return address, but
     it cannot make the unsynchronised check perfectly atomic.
   - The injector accepts the `SYSTEM_PROCESS_INFORMATION` layout with
     `Threads` at `+0x100` (current Windows 11 builds where
     `PeakWorkingSetSize` is `SIZE_T`) and the older `+0xF8` layout; it detects
     the layout from the target process entry and validates every thread's
     `ClientId.UniqueProcess`, `ThreadState`, and `WaitReason` before use.
     Stack return-target offsets are build-specific but are read from the live
     target stack rather than hardcoded.
2. **What the lab victim implements (test harness only)**
   - The self-spawned victim is `app.exe --victim --victim-wait MS
     --victim-mode queue`.
   - `--victim-mode queue` (default) creates an I/O completion port and a
     worker thread that blocks in `GetQueuedCompletionStatus(...,
     INFINITE)`. Its wait reason is `WrQueue` and the return address at its
     `[RSP]` is inside `kernelbase.dll` (the instruction after the
     `NtRemoveIoCompletion` call). The victim also creates a named auto-reset
     event `Local\procinj-wth-wake-<pid>`; its main thread waits on that event
     and, when signaled, posts one dummy completion packet to the IOCP so the
     waiting worker returns from its wait.
   - This worker thread and wake event are **purely lab preconditions** and
     must not be assumed of a real target. The lab victim may also contain an
     unrelated ntdll thread-pool worker waiting in `NtWaitForWorkViaWorkerFactory`;
     the injector's kernelbase/kernel32 preference selects the IOCP worker.
   - `--victim-mode` accepts only `queue`.
3. **Real-target selection, validation, and failure**
   - Use `--pid PID` for an existing process, optionally `--thread-id TID` for
     a known waiting thread and `--wait-reason queue|any` (default `queue`).
   - Without `--thread-id`, the injector enumerates all threads of the target
     from `SystemProcessInformation`, logs the candidates (`tid`, state, wait
     reason), skips non-waiting/wrong-wait-reason threads, probes each candidate
     with `OpenThread(THREAD_GET_CONTEXT)` + `GetThreadContext` +
     `ReadProcessMemory([RSP])`, and validates the return address against the
     target's module list (`CreateToolhelp32Snapshot` +
     `Module32FirstW/NextW`).
   - With an explicit `--thread-id`, a missing thread, wrong state/wait reason,
     inaccessible thread, or invalid return target is reported with the
     specific rejection reason and injection fails gracefully. It does not
     force the wrong thread.
   - If no suitable thread is found within the short selection window, the
     injector fails with the last validation error and exits nonzero without
     writing anything. If the thread is patched but never wakes within
     `--timeout`, the injector restores the original return address and reports
     that the payload was not verified.
   - The injector checks that the stack slot still contains the original return
     address immediately before writing; if the thread woke and changed its
     stack, it aborts without patching.
   - `print_message` on an existing `--pid` target has no observable
     in-process artifact, so use `create_temp_file` to verify a real target.
     `exit_error` is refused on an existing `--pid` target.
4. **Cleanup and restoration**
   - On successful payload return, the stub itself restores all GPRs and
     `RFLAGS`, writes the completion marker, and jumps to the saved original
     return address; no context-restore API is needed. The injector waits
     `RESTORE_SETTLE_MS` and frees both remote allocations.
   - On timeout with the target still alive, the injector writes the original
     return address back to the stack slot and leaves the remote blob/marker
     in place (the thread may already have popped the return address and be
     entering the stub; freeing immediately could crash it). This is reported
     in the trace.
   - Spawned victims are terminated unless `--keep-victim` is given. Existing
     `--pid` targets are never terminated; the injector only closes its handles
     and leaves the target running.
   - The stub saves/restores GPRs and `RFLAGS`; it does not save XMM/FP state.
     The bundled test shellcodes do not rely on XMM state, but an arbitrary
     `--shellcode` file that clobbers non-volatile XMM registers could disturb
     the interrupted thread.

## Payload verification

By default the injector spawns its own benign victim process, injects into it
by PID, signals the lab wake event after patching, and waits for the payload
side effect. Handles are inherited so test shellcode output appears in the
captured stdout.

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout; completion marker confirms the payload returned and the stub restored/jumped back |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists after the completion marker |
| `exit_error` | victim exits with code `42` (waited up to `--timeout`); no marker because `ExitProcess` does not return |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single
executable. Use `--shellcode FILE` to inject an arbitrary raw returning
shellcode file (provided separately on the target), and `--pid PID` to target
an already-running process.

Verified on the lab Windows 11 23H2 VM (build 22631.6199) with all three
embedded payloads, plus `--rwx` and `--wait-reason any`.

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
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --rwx" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --wait-reason any" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--pid PID --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--pid PID --thread-id TID --payload create_temp_file" ../../exec.sh
```

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for execution / verification (default 5000)
--thread-id TID        target this specific waiting thread
--wait-reason MODE     queue (default, WrQueue only) | any
--victim-mode MODE     queue (for --victim or the spawned victim)
--rwx                  allocate PAGE_EXECUTE_READWRITE instead of RW -> RX
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout (PID, required precondition, victim mode /
real-target note, lab wake event, target modules, candidate threads and
rejection reasons, selected thread state/wait reason/`RSP`/return target,
allocations, blob layout, stub entry, stack-slot overwrite, trigger/wait,
marker/exit observation, payload verification, cleanup).

## Notes / limitations

- `NtQuerySystemInformation(SystemProcessInformation)`, `GetThreadContext`
  (without suspend), and cross-process stack writes are the core signals.
  This technique avoids `SuspendThread`/`ResumeThread`,
  `THREAD_SUSPEND_RESUME`, `THREAD_SET_CONTEXT`, `SetThreadContext`, APC, and
  remote thread creation, but still requires `PROCESS_VM_WRITE` and performs
  writes to a remote thread stack.
- The target thread must wake by itself; a dormant waiting thread that never
  receives an event will time out. Real-target selection therefore needs
  knowledge of which waiting thread is actively serviced (e.g. a thread-pool
  worker or IOCP listener).
- The return target must lie in `ntdll`, `kernel32`, or `kernelbase`; other
  modules are rejected as unsupported. A syscall wrapper reached through an
  unexpected module or an inlined wait may not match.
- The stack-slot patch is inherently unsynchronised (no suspend), so there is
  a small race if the waiting thread wakes during the sample/patch window; the
  injector checks the slot content before patching and aborts on mismatch.
- The stub preserves GPRs and `RFLAGS` but not XMM/FP registers; the embedded
  test shellcodes are safe, arbitrary shellcode should preserve non-volatile
  XMM state itself.
- Tested on the lab Windows 11 23H2 VM (build 22631.6199); Wine is not a
  reliable environment for cross-process waiting-thread/stack hijacking.
