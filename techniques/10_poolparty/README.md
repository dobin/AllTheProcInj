# 10. PoolParty (thread-pool TP_DIRECT work-item injection)

This technique implements **PoolParty variant 7** (TP_DIRECT insertion) from
SafeBreach Labs' Windows thread-pool injection family. Instead of creating a
remote thread or queuing an APC, it inserts a crafted work item into the
target's existing worker factory / thread-pool infrastructure:

1. `OpenProcess` with `PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
   PROCESS_VM_READ | PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION |
   SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`).
2. Enumerate the target's handles with
   `NtQueryInformationProcess(ProcessHandleInformation)`.
3. Find and duplicate a `TpWorkerFactory` handle and its `IoCompletion` handle
   (validated with `NtQueryObject(ObjectTypeInformation)`). If the worker
   factory can be queried with `NtQueryInformationWorkerFactory`, its
   `StartParameter` (`TP_POOL*`) is read and `TP_POOL.CompletionPort` at
   offset `+0x40` is used as a hint to pick the correct IoCompletion handle;
   otherwise the injector falls back to the first duplicable `IoCompletion`.
4. Allocate and write the payload plus a small callback stub into remote memory
   (`RW -> RX`), and a crafted `TP_DIRECT` work item into a separate `RW`
   allocation. `TP_DIRECT.Callback` points to the stub.
5. Call `NtSetIoCompletion(duplicated_iocp, remote_TP_DIRECT, NULL, 0, 0)`.
   A waiting target thread-pool worker dequeues the packet and calls the
   callback on its existing pool thread.
6. The stub aligns the stack, calls the payload, writes a completion marker to
   remote `RW` memory, and returns cleanly to the thread-pool dispatcher.

No `CreateRemoteThread`, `NtCreateThreadEx`, `RtlCreateUserThread`, or APC is
used. The injector does not call `VirtualProtectEx` on any target module code
or patch the target's ntdll.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Completion marker observed; `MutaGen-ICE` appears in captured stdout for the self-spawned victim |
| `create_temp_file` | Completion marker observed and `%TEMP%\<victim pid>.txt` exists |
| `exit_error` | Self-spawned victim exits with code `42` |

Use `--shellcode FILE` for arbitrary raw shellcode and `--pid PID` for an
existing target.

## Build and test

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
make test            # runs print_message, create_temp_file, exit_error via ../../exec.sh
make test-print
make test-temp
make test-exit
```

Run tests sequentially (the remote harness shares `C:\lab\in\app.exe` and
`C:\lab\out`). `SHELLCODE_DIR` can be overridden if the payload `.bin` files
live elsewhere.

## Preconditions

### Required target precondition (real target)

- Same-user, x64 running process with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
  PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION | SYNCHRONIZE`.
- An active thread pool / `TpWorkerFactory` with at least one worker thread
  waiting on the worker factory (or otherwise able to dequeue the queued
  completion packet).
- A duplicable `IoCompletion` handle associated with that worker factory, with
  `IO_COMPLETION_MODIFY_STATE` access, that `NtSetIoCompletion` accepts.
- The target must tolerate the callback stub/payload running on one of its
  existing pool threads. The embedded payloads preserve non-volatile registers
  and return cleanly; `exit_error` is only allowed on a self-spawned victim.
- Structure layout assumption: `TP_DIRECT` is 72 bytes on x64 Windows 10/11.
  The optional `TP_POOL.CompletionPort` probe assumes offset `+0x40` on the
  tested x64 layout; it is only a selection hint and falls back to a live
  `IoCompletion` handle scan if the offset does not validate. Tested on
  Windows 11 23H2 (build 22631). Other Windows builds may have different
  internal offsets; the injector fails gracefully if handles/structures cannot
  be validated.

### What the lab victim implements

`app.exe --victim --victim-mode pool` is a test harness, not a generic real
target. It creates a process thread pool with `CreateThreadpool`, sets the
minimum worker count to 1, keeps a `CreateThreadpoolWait` pending on an
unsignaled event, and runs a periodic no-op `CreateThreadpoolTimer`. This
ensures a `TpWorkerFactory`/`IoCompletion` exists and a worker is waiting so
the TP_DIRECT packet is dequeued deterministically. Real targets do not
necessarily expose this exact pool state; the pool objects are created solely
as a lab precondition.

### Real-target selection and failure behavior

Use `--pid PID` to target an existing process. The injector enumerates and
validates the target's handles at runtime and prints the matched target/local
handle values. `--iocp-handle HANDLE` forces a specific target IoCompletion
handle value when a process has several completion ports. If no
`TpWorkerFactory`/`IoCompletion` handle can be duplicated, if the handle lacks
`IO_COMPLETION_MODIFY_STATE`, or if no worker dequeues the packet within
`--timeout`, the injector reports the missing precondition and exits nonzero.
For existing targets verify with `create_temp_file` rather than relying on
inherited stdout.

## Cleanup and restoration

- After the completion marker is observed, the injector waits a 200 ms settle
  window so the stub has returned to the thread-pool dispatcher, then frees the
  staged executable and `TP_DIRECT` buffers and checks that the target process
  is still running.
- No target code, module bytes, or pointers are patched, so there is no code
  restoration step. The queued work item is consumed by the worker.
- If a queued packet times out with no completion marker, the staged buffers
  are intentionally left allocated and reported, because a target pool worker
  might still reference the `TP_DIRECT` structure. Spawned victims are
  terminated during cleanup unless `--keep-victim` is supplied.
- `exit_error` terminates the victim; remote buffers are not freed in that
  case because the target is gone.

## Options

```
--pid PID            inject into existing process (default: spawn --victim)
--payload NAME       print_message | create_temp_file | exit_error
--shellcode FILE     raw shellcode file instead of embedded payload
--victim-wait MS     victim lifetime (default 20000)
--timeout MS         wait for payload completion (default 5000)
--variant direct     PoolParty variant 7 (TP_DIRECT insertion; default)
--iocp-handle HANDLE force a specific target IoCompletion handle value
--victim-mode pool   victim mode for --victim/spawned victim (default)
--keep-victim        leave the spawned victim running
```

This build implements the TP_DIRECT variant (variant 7) only; the other seven
PoolParty variants are not implemented here.
