# 3. APC queue injection

`OpenProcess` -> `VirtualAllocEx` -> `WriteProcessMemory` -> `VirtualProtectEx`
(RW -> RX) -> queue a user APC to an existing target thread.

No remote thread is created. The injector requests `PROCESS_VM_OPERATION |
PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (not
`PROCESS_CREATE_THREAD`) and opens the target thread with `THREAD_SET_CONTEXT`.

Two delivery modes are supported:

- **`--mode normal` (default)** uses `QueueUserAPC`. Ordinary user APCs only run
  when the target thread enters an alertable wait.
- **`--mode special` / `--special`** uses `NtQueueApcThreadEx2` with
  `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC` (fallback `QueueUserAPC2`). A
  special-user APC runs when the target thread returns to user mode, without an
  alertable wait. Requires Windows 11 (build 22000+) or Server 2022; the APIs are
  resolved dynamically and the tool reports an error if neither is available.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Access rights: same-user running PID with `PROCESS_VM_OPERATION |
     PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE` and a target
     thread openable with `THREAD_SET_CONTEXT`.
   - Plain APC (`--mode normal`): the target must already have (or reach) a
     thread in an **alertable wait** (`SleepEx(..., TRUE)`,
     `WaitForSingleObjectEx(..., TRUE)`, an alertable thread-pool worker, etc.).
   - Special-user APC (`--mode special`): Windows 11 build 22000+ / Server 2022,
     and a **non-suspended, non-terminated target thread that returns to user
     mode** (a running thread, a thread doing short sleeps/waits, or any thread
     that completes a syscall/wait). No alertable wait is required.
   - Arbitrary real processes do not automatically satisfy either mode.
2. **What the lab victim implements (test harness only)**
   - The self-spawned victim is `app.exe --victim --victim-wait MS
     --victim-mode sleep|alertable`.
   - `--victim-mode alertable` loops `SleepEx(..., TRUE)` so plain
     `QueueUserAPC` can drain; this is purely a lab precondition and must not be
     assumed of a real target.
   - `--victim-mode sleep` loops in 50 ms `Sleep` slices so the thread returns
     to user mode periodically for special-user APC delivery.
   - By default the spawner selects `alertable` for normal mode and `sleep` for
     special mode; `--victim-mode` can override it.
3. **Real-target selection, validation, and failure**
   - Use `--pid PID` for an existing process; use `--thread-id TID` to target a
     known thread (for plain APC, a known alertable thread; for special APC, a
     thread that returns to user mode). Without `--thread-id`, existing targets
     enumerate all non-suspended threads and queue on each.
   - The injector validates candidate threads: `OpenThread` must succeed, and
     `NtQueryInformationThread` (`ThreadIsTerminated`, `ThreadSuspendCount`) is
     used when available to reject terminated or suspended threads. With
     `--thread-id`, an invalid/suspended/terminated thread fails explicitly.
   - Alertability and "will return to user mode" cannot be proven remotely. The
     injector reports this, and verifiable payloads fail gracefully on
     `--timeout` with a message pointing at `--thread-id` / `--mode special`.
     `print_message` on an existing `--pid` target has no observable in-process
     artifact, so use `create_temp_file` to verify a real target.
4. **Cleanup and restoration**
   - The shellcode runs as an APC and returns cleanly to the ntdll APC
     dispatcher; the operating system restores the thread's interrupted context,
     so no thread context/stack patch needs reversal.
   - The remote buffer is staged RW (or RWX with `--rwx`) and flipped to RX. It
     is freed only when no queued APC can still reference it (verified
     single-thread execution, or process exit). If an APC may still be pending
     in a surviving target, the injector leaves the allocation in place rather
     than freeing memory a future APC would jump into; this is reported in the
     trace. Handles are always closed.
   - Spawned victims are terminated unless `--keep-victim` is given. Existing
     `--pid` targets are never terminated; `exit_error` is only used on
     self-spawned victims.

## Payload verification

By default the injector spawns its own benign victim process, injects into it
by PID, and waits for the APC side effect. Output handles are inherited by the
victim so the test shellcodes in `~/repos/Mutagen-ICE/data/shellcodes` can be
observed end to end:

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout after the delivery wait |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists (polled up to `--timeout`) |
| `exit_error` | victim exits with code `42` (waited up to `--timeout`) |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single executable.
Use `--shellcode FILE` to inject an arbitrary raw shellcode file, and
`--pid PID` to target an already-running process.

## Build

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
```

`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Test with exec.sh (remote Windows VM)

Run tests sequentially (`exec.sh` shares `C:\lab\in` and `C:\lab\out`):

```sh
make test                  # plain QueueUserAPC (alertable victim)
make test-special          # NtQueueApcThreadEx2 special-user APC (sleep victim)
make test-print            # or individually
make test-temp
make test-exit
make test-special-print
make test-special-temp
make test-special-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload print_message --mode special" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file --mode special" ../../exec.sh
```

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for APC execution / verification (default 5000)
--mode normal|special  plain QueueUserAPC (default) or special-user APC
--special              shorthand for --mode special
--thread-id TID        queue the APC only on this target thread
--rwx                  allocate PAGE_EXECUTE_READWRITE instead of RW -> RX
--victim-mode MODE     sleep | alertable (for --victim or the spawned victim)
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout (PID, mode, required precondition, victim
mode / real-target note, allocated address, bytes written, target TIDs, API used
per queued APC, verification result, cleanup).

## Notes / limitations

- For a spawned victim the main thread is targeted. For `--pid` targets without
  `--thread-id`, all non-suspended threads are enumerated and an APC is queued
  on each. With `--mode special` and multiple threads, the shellcode can run
  more than once (test payloads are idempotent/benign); restrict with
  `--thread-id` for custom payloads.
- Plain `QueueUserAPC` will not execute on a thread that never enters an
  alertable wait. Verification (`create_temp_file`, `exit_error`) fails with a
  timeout in that case; `print_message` can only wait out the delivery window
  because it has no in-process artifact to poll.
- Cross-process APC queueing is high-signal telemetry; pair with indirect
  syscalls / call-stack work if evading EDR.
