# 14. Control-flow hijacking via data pointers

This technique overwrites a writable function pointer ("data pointer") in the
target's `combase.dll` instead of creating a remote thread or queueing an APC.
The target pointer is `combase.dll!__guard_check_icall_fptr`, the CFG
indirect-call check function pointer invoked by the ~2000 MIDL-generated COM
proxy forwarding stubs in `combase.dll`. Because `combase.dll` is a KnownDll,
the pointer address is the same in the injector and target processes.

1. The injector loads `combase.dll` locally and resolves the exported
   `NdrProxyForwardingFunction13`. It egg-hunts the 9-byte pattern
   `4c 8b 11 49 8b 4a 68 ff 15` (`mov r10,[rcx]; mov rcx,[r10+0x68];
   call qword ptr [rip+disp32]`) and decodes the RIP-relative displacement to
   locate `__guard_check_icall_fptr` in the `.rdata` section.
2. After obtaining the target PID, it verifies the target has `combase.dll`
   loaded and computes the pointer's target address from the module offset. It
   also verifies that the KnownDll modules containing the local
   `kernel32!VirtualProtect` and `kernel32!CreateThread` addresses are mapped at
   the same bases in the target, so those embedded addresses are valid there.
3. The injector opens the target with
   `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
   PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`) and
   reads the target's original pointer value.
4. For a self-spawned victim, the injector waits for the per-PID ready event
   (`Local\procinj14-ready-<pid>`) that the victim signals only after loading
   `combase.dll` and resolving `NdrProxyForwardingFunction13`, avoiding a
   loader race when checking the target's module list.
5. Three pieces are staged in the target:
   - an RX code region containing a 180-byte PIC guard-check stub, a thread
     entry wrapper at `+0x100`, and the payload at `+0x200`;
   - an RW page containing a 32-bit completion state marker.
6. The injector temporarily makes the pointer's page writable with
   `VirtualProtectEx`, writes the stub address to `__guard_check_icall_fptr`,
   restores the original `PAGE_READONLY` protection, and verifies the read-back.
7. When the target performs a normal CFG-guarded COM proxy call, `combase.dll`
   calls through the overwritten pointer into the stub. The stub preserves all
   volatile argument registers (including `rcx`, which holds the call target),
   restores the original pointer value via `VirtualProtect`, and calls
   `CreateThread` inside the target to run the payload through the thread
   wrapper. The wrapper sets `state = RUNNING`, calls the payload, then sets
   `state = DONE` and returns cleanly, exiting the new thread.
8. The injector observes the stub's pointer restoration and the completion
   marker, restores the pointer itself on failure paths, verifies the payload
   side effect, checks target stability, and frees the staged pages.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Completion marker observed; `MutaGen-ICE` appears in captured stdout for the self-spawned victim (marker only for an existing `--pid` target) |
| `create_temp_file` | Completion marker observed and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Target exits with code `42` (no completion marker required) |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` for
an existing COM-active process. `exit_error` is refused with `--pid` so an
existing process cannot be terminated by mistake.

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

- x64 Windows process with `combase.dll` loaded. On the tested Windows 11 23H2
  (build 22631) layout, `NdrProxyForwardingFunction13` contains the expected
  `ff 15` RIP-relative reference within its first 512 bytes and
  `__guard_check_icall_fptr` resides on a `PAGE_READONLY` page that can be
  made writable with `VirtualProtectEx`. The pattern/layout is build-dependent;
  the injector fails cleanly if the pattern or pointer is missing.
- The target must actually exercise its CFG-guarded COM proxy/indirect-call
  path (for example `NdrProxyForwardingFunction13` / COM proxy method calls)
  while the pointer is overwritten. A running process that has `combase.dll`
  loaded but never makes a guarded COM proxy call will time out; the injector
  then restores the pointer and exits nonzero. COM activity from interactive
  UI/COM-heavy processes is the realistic trigger.
- `combase.dll` and the module(s) owning the embedded `VirtualProtect` and
  `CreateThread` addresses must be mapped at the same KnownDll-compatible
  bases as in the injector (`kernel32.dll` on the tested build). The injector
  checks both target module presence and base equality before patching; a
  layout mismatch fails cleanly.
- Same-user access with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
  PROCESS_QUERY_INFORMATION | SYNCHRONIZE`. `PROCESS_CREATE_THREAD` is not
  requested from the injector; the stub uses the target's own `CreateThread`.
- Hardened/custom builds or CFG policy variations may change the guard pointer
  target/semantics. The tested VM build uses `combase.dll` at a fixed KnownDll
  base and the original pointer resolves into `combase.dll` executable code
  (`_guard_check_icall_nop`).
- A payload that returns (the embedded test payloads and user-supplied
  shellcode) lets the wrapper mark `DONE` and frees the staged pages. A payload
  that never returns leaves the staged allocations in place and the marker at
  `RUNNING`; the injector reports this rather than freeing code still in use.

### What the lab victim implements

`--victim-mode com` (default for the self-spawned victim) loads `combase.dll`,
resolves `NdrProxyForwardingFunction13`, builds a fake proxy object whose
`+0x20` field points to a fake interface whose vtable at `+0x68` points to a
harmless local target function, and calls `NdrProxyForwardingFunction13` in a
loop every 10 ms for `--victim-wait` ms. That call deterministically executes
`combase.dll`'s CFG guard check through `__guard_check_icall_fptr` and then
jumps to the harmless target, mimicking the indirect dispatch used by real COM
proxy stubs. This fake proxy/vtable and loop are **purely a test
precondition**; a real process must already perform COM proxy calls itself,
and `--pid` does not create that activity.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns
  `app.exe --victim --victim-mode com --victim-wait MS` and targets it by PID.
- With `--pid PID`, it uses that existing process only. If `combase.dll` is not
  loaded, the guard-pointer pattern cannot be found, the required KnownDll
  module bases do not match, or the original pointer is invalid/non-executable,
  it exits nonzero before modifying the target.
- If the target has no COM proxy activity during `--timeout`, the injector
  restores the original pointer if still patched and exits nonzero. For an
  existing target, verify with `create_temp_file` and check
  `%TEMP%\<target pid>.txt`; do not use `exit_error` against a real process.
- Stub restoration happens immediately after the first guarded call (before
  `CreateThread`), and the injector additionally restores the pointer on
  timeout/cleanup paths, so the target's COM calls return to normal quickly.

## Cleanup and restoration

- The pointer page is changed to `PAGE_READWRITE` only for the write and
  immediately restored to its original protection; read-back verifies the swap.
- The stub restores `__guard_check_icall_fptr` to the original `combase.dll`
  value and restores the page protection before creating the payload thread, so
  subsequent COM calls do not re-enter the stub.
- The payload thread wrapper writes `DONE` after the payload returns. The
  injector waits `150 ms` after restoration, confirms the target is still
  alive, and frees the staged RX code region and RW state page. If the marker
  is still `RUNNING` at timeout (non-returning payload), staged memory is
  intentionally left allocated and reported.
- On any failure after patching, cleanup restores the original pointer value
  and page protection when possible before freeing staged memory. Spawned
  victims are terminated during cleanup unless `--keep-victim` is set; an
  `exit_error` victim has already exited with code `42`.

## Options

```
--pid PID            target an existing process with combase.dll loaded and COM activity
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for payload completion marker (default 5000)
--victim-mode com    victim mode for --victim/spawned victim (com)
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: run COM proxy call loop for --victim-wait
```
