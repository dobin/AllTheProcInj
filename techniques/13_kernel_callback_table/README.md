# 13. KernelCallbackTable injection

This technique overwrites an entry in the target process's
`KernelCallbackTable` so a kernel-dispatched GUI callback runs shellcode on the
target's existing UI thread. It uses no remote thread, APC, or thread-context
hijack:

1. The injector resolves its own `ntdll!NtQueryInformationProcess` and opens the
   target with
   `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
   PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`).
2. `NtQueryInformationProcess(ProcessBasicInformation)` returns the target PEB
   address. The injector reads `PEB+0x58` to obtain the
   `KernelCallbackTable` pointer, then reads the selected table slot
   (`--callback-index`, default `0` = `__fnCOPYDATA`) and validates that it
   points into executable memory (normally `USER32.dll!apfnDispatch`).
3. Two remote pages are staged:
   - a `RW -> RX` page containing a small callback wrapper stub followed by the
     payload shellcode;
   - a `RW` page containing a completion-state word.
4. The selected callback-table entry is temporarily made writable with
   `VirtualProtectEx`, overwritten with the wrapper stub address via
   `WriteProcessMemory`, and the original page protection is restored.
5. The injector finds a top-level window owned by the target and sends
   `WM_COPYDATA` with `SendMessageTimeoutW`. Win32k dispatches the kernel
   callback through the overwritten table slot, invoking the wrapper stub on
   the target's UI thread.
6. The stub aligns the stack, calls the payload, writes `state = DONE`, and
   returns `0` cleanly to the callback dispatcher.
7. The injector detects the completion marker, restores the original
   `KernelCallbackTable` entry, waits a short settle period, verifies the
   payload side effect, and frees the staged remote allocations while
   confirming the target is still alive.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Completion marker observed; `MutaGen-ICE` appears in captured stdout for the self-spawned victim (marker only for an existing `--pid` target) |
| `create_temp_file` | Completion marker observed and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Completion marker not required; self-spawned victim exits with code `42` |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` for
an existing GUI target. `exit_error` is refused with `--pid` so an existing
process cannot be terminated by mistake.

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

- x64 Windows GUI process with `user32.dll` loaded. The PEB
  `KernelCallbackTable` field at offset `0x58` must be non-NULL and point to a
  readable callback table whose selected slot points into executable user32
  code (`__fnCOPYDATA` is slot `0` on the tested layout).
- The target must own at least one top-level window reachable from the
  injector's window station/desktop, and the target's UI thread must pump
  messages so the `WM_COPYDATA` dispatch can be processed. Console-only and
  service processes with no windows cannot be targeted.
- Same-user access with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
  PROCESS_QUERY_INFORMATION | SYNCHRONIZE`. The injector must be able to
  `SendMessageTimeoutW` to the target window; UIPI/integrity-level isolation or
  a different session/desktop can block delivery.
- Structure assumption: x64 `PEB.KernelCallbackTable` is at `+0x58`; slot `0`
  is `__fnCOPYDATA` on Windows 10/11 builds tested here (Windows 11 23H2 build
  22631). The callback index/layout is build-dependent; use `--callback-index`
  when targeting a build where `__fnCOPYDATA` is at a different slot. The
  injector fails cleanly if the pointer is NULL, the entry is not executable,
  or the window/message trigger is unavailable.
- A returning payload (or the default embedded payloads, including
  `exit_error` on a self-spawned victim) is expected; a payload that hangs
  leaves the staged buffers allocated rather than freeing memory still in use.

### What the lab victim implements

`--victim-mode window` (default for the self-spawned victim) creates a hidden
top-level window of class `procinj13_kct_window` and runs a
`PeekMessage`/`DispatchMessage` loop for `--victim-wait` ms. Creating the window
loads `user32.dll` and initializes the PEB `KernelCallbackTable`. This window
and message pump are **purely a test precondition**; a real target must already
provide a GUI window/message loop, and `--pid` does not create one for it.

`--victim` is the internal victim mode used by the injector; it requires
`--victim-mode window` and exits after `--victim-wait`.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns `app.exe --victim --victim-mode window
  --victim-wait MS`, waits up to 3 seconds for its top-level window, and injects
  into it.
- With `--pid PID`, it enumerates top-level windows owned by that PID (preferring
  a visible one, falling back to a hidden top-level window). If none exists it
  reports the missing GUI precondition and exits nonzero before modifying the
  target.
- `--callback-index INDEX` selects the table slot to overwrite (default `0`).
  The injector reads the original entry, validates it is canonical and
  executable, and reports its owning module.
- If the table pointer/entry is invalid, the payload marker is not observed, or
  the trigger times out, the injector restores the original entry when
  possible and exits nonzero. For an existing target verify with
  `create_temp_file` and check `%TEMP%\<target pid>.txt`; do not use
  `exit_error` against a real process.

## Cleanup and restoration

- The injector patches only the single selected `KernelCallbackTable` entry and
  restores the original pointer immediately after the completion marker (and
  on cleanup/failure paths after patching). Page protection is restored after
  each write.
- The target's user32 module code and the original callback table allocation
  are never modified beyond that temporary slot swap.
- After restoring the entry, the injector waits `150 ms`, verifies the payload
  side effect, frees the staged RX/RW pages, and checks that the target process
  is still running.
- If the payload is still marked `RUNNING` at timeout, or restoration/window
  state cannot be confirmed, the staged buffers are intentionally left
  allocated and reported rather than freed while potentially in use.
- Spawned victims are terminated during cleanup unless `--keep-victim` is set;
  an `exit_error` victim has already exited with code `42`.

## Options

```
--pid PID            target an existing GUI process with a top-level window
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for payload completion marker (default 5000)
--callback-index N   KernelCallbackTable slot to overwrite (default 0 = __fnCOPYDATA)
--victim-mode window victim mode for --victim/spawned victim (window)
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: create window/message loop and exit
```
