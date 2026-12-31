# 9. Thread Name-Calling

`OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ |
PROCESS_QUERY_INFORMATION | SYNCHRONIZE)` (no `PROCESS_VM_WRITE`, no
`PROCESS_CREATE_THREAD`):

1. `NtSetInformationThread(ThreadNameInformation)` with a custom
   `UNICODE_STRING` stores the raw payload bytes in the kernel thread name
   (`_ETHREAD->ThreadName`). Using the native API directly avoids the
   `SetThreadDescription` NUL-terminator limitation and preserves embedded NUL
   bytes; odd-sized payloads are padded with one zero byte because the kernel
   requires an even length.
2. `NtQueueApcThreadEx2(..., QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC,
   kernelbase!GetThreadDescription, NtCurrentThread(), scratch, NULL)` runs
   `GetThreadDescription` on the same target thread. It allocates a heap buffer
   in the target process, copies the thread name into it, and writes the buffer
   pointer to `scratch`.
3. The injector reads `scratch` with `ReadProcessMemory` and validates that the
   pointed-to buffer contains the payload bytes. The scratch slot is an unused
   PEB offset (`PEB+0x340` by default, configurable with `--scratch-offset`) or
   a disposable `VirtualAllocEx` slot with `--scratch-alloc`.
4. `VirtualProtectEx` changes the heap page to `PAGE_EXECUTE_READWRITE`. The
   returned buffer is a shared heap allocation, so the page cannot simply be
   made RX without affecting other heap objects on the same page.
5. A second special-user APC (`NtQueueApcThreadEx2`, with `QueueUserAPC2`
   fallback for the execution APC) jumps to the remote buffer. The payload
   returns to the ntdll APC dispatcher and the target thread continues normally.
6. After verification the injector restores the original heap page protection,
   clears the thread description, and queues a special APC to `ntdll!RtlFreeHeap`
   for the heap buffer. Handles are closed.

The RPC Proxy variant (RPC server/helper DLL split, chunking, encrypted
shellcode) is out of scope for this standalone implementation; the core
Thread Name-Calling primitive above is implemented.

## Payload verification

By default the injector spawns its own benign victim process (`app.exe --victim
--victim-mode sleep`), injects into it by PID, and verifies the payload. Output
handles are inherited by the victim so `print_message` appears in captured
stdout:

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout after the delivery wait |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists (polled up to `--timeout`) |
| `exit_error` | victim exits with code `42` (waited up to `--timeout`) |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single executable.
Use `--shellcode FILE` to inject arbitrary raw shellcode (<= `0xFFFE` bytes),
and `--pid PID` to target an already-running process.

## Build and test

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
make test            # runs all three embedded payloads via ../../exec.sh
make test-print
make test-temp
make test-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --scratch-alloc" ../../exec.sh
```

Run tests sequentially (`exec.sh` shares `C:\lab\in` and `C:\lab\out`).
`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Same-user, x64 running process openable with `PROCESS_VM_OPERATION |
     PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE`.
     `PROCESS_VM_WRITE` and `PROCESS_CREATE_THREAD` are **not** requested.
   - Windows 10 1607+ for thread descriptions and a build exporting
     `NtQueueApcThreadEx2` / `ZwQueueApcThreadEx2` (Windows 10 19045+ /
     Windows 11, Server 2022+) for special-user APC staging. `QueueUserAPC2`
     is only a fallback for the single-argument execution APC.
   - At least one non-suspended, non-terminated target thread openable with
     `THREAD_SET_CONTEXT | THREAD_SET_LIMITED_INFORMATION` (plus query rights
     when available) that **returns to user mode periodically** (for example a
     thread doing short sleeps/waits, or any running thread that completes
     syscalls). The special-user APC does not require an alertable wait.
   - The PEB offset used as the pointer scratch slot (default `0x340`) must be
     unused/writable on the target Windows build. If that cannot be assumed,
     use `--scratch-alloc` (allocates a disposable pointer slot without
     `PROCESS_VM_WRITE`) or `--scratch-offset HEX`.
   - Payload size must be <= `0xFFFE` bytes (thread description limit). The
     payload should return cleanly (or be `exit_error`); raw long-running
     shellcode may still be executing when cleanup restores page protection.
2. **What the lab victim implements (test harness only)**
   - `app.exe --victim --victim-wait MS --victim-mode sleep` (default) loops in
     50 ms `Sleep` slices so the main thread returns to user mode periodically
     for special-user APC delivery. This deterministic user-mode return loop is
     purely a lab precondition and must not be assumed of a real target.
3. **Real-target selection, validation, and failure**
   - Use `--pid PID` for an existing process and `--thread-id TID` to select a
     known thread that returns to user mode. Without `--thread-id`, the
     injector enumerates non-suspended target threads and picks the first one it
     can open; thread safety/responsiveness cannot be proven remotely.
   - The injector validates the chosen thread with `OpenThread` and, when
     `NtQueryInformationThread` is available, rejects terminated
     (`ThreadIsTerminated`) and suspended (`ThreadSuspendCount`) threads.
   - Staging is validated end to end: after queueing the `GetThreadDescription`
     APC the injector polls the scratch slot up to `--timeout` and compares the
     bytes at the returned pointer against the payload. If the APC is never
     delivered or the scratch slot is invalid, it fails cleanly with a timeout
     message pointing at `--thread-id` / `--scratch-alloc`. Use
     `create_temp_file` to verify an existing `--pid` target.
4. **Cleanup and restoration**
   - On success the original heap page protection (`old_protect`, normally
     `PAGE_READWRITE`) is restored, the thread description is cleared with an
     empty `ThreadNameInformation`, and a special APC to `ntdll!RtlFreeHeap` is
     queued to release the target heap buffer allocated by
     `GetThreadDescription`.
   - If an execution APC may still be pending after a timeout, the injector
     leaves the heap page RWX (and reports it) rather than restoring RX/RW and
     causing a delayed APC to fault on NX memory.
   - A `--scratch-alloc` scratch slot is released with `VirtualFreeEx`; PEB
     scratch offsets are left overwritten with the returned pointer because the
     injector does not request `PROCESS_VM_WRITE`.
   - Handles are closed. Spawned victims are terminated unless `--keep-victim`
     is given; existing `--pid` targets are never terminated, and `exit_error`
     is only used on self-spawned victims.

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           staging/execution/verification timeout (default 5000)
--thread-id TID        stage/execute on this target thread (must return to user mode)
--scratch-offset HEX   unused PEB offset for the returned pointer (default 0x340)
--scratch-alloc        use a disposable VirtualAllocEx pointer slot instead of PEB
--victim-mode sleep    victim mode for --victim/spawned victim (default)
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout (PID, target TID, remote PEB, scratch slot,
thread-name staging size, `GetThreadDescription` APC, returned heap pointer and
byte verification, old/new heap page protection, execution APC API, payload
verification result, restore/clear/free cleanup).

## Notes / limitations

- ETW thread-name events (`EtwTraceThreadSetName`) correlate with the
  `NtSetInformationThread(ThreadNameInformation)` call; special-user APC
  queueing, cross-process `VirtualProtectEx`, and the
  `GetThreadDescription` heap allocation are also observable telemetry.
- The heap page containing the returned buffer is temporarily RWX because other
  heap data shares the page; this is the main memory-scanning indicator of the
  basic variant.
- The target must not block all its threads indefinitely (the selected thread
  must return to user mode for both APCs). Suspended/terminated threads are
  filtered; a thread that never returns to user mode causes a clean timeout.
- Processes with `PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE`
  are known to break thread-name APIs; `PROHIBIT_DYNAMIC_CODE` prevents
  execution from the heap page.
