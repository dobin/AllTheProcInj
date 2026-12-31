# AGENT.md - Process Injection Evaluation Lab

This repo is a lab for implementing the shellcode-based remote process injection
techniques described in `remote-process-injection.md`. Each technique gets its
own self-contained MinGW-w64 64-bit Windows executable and Makefile under
`techniques/<N>_<name>/`, and is verified on the Windows VM with `exec.sh`.

Read `remote-process-injection.md` for the mechanism, APIs, and OPSEC notes of
each technique before implementing it. Only implement the in-scope techniques
listed there (running-process, position-independent shellcode injection).

---

## Existing implementation: use technique 1 as the template

`techniques/1_classic/` is the reference implementation. Copy its structure and
conventions for the remaining techniques:

```
techniques/<N>_<name>/
  main.c
  Makefile
  README.md
  .gitignore
  app.exe                 # build output (ignored)
  embedded_shellcodes.h   # generated (ignored)
```

Template Makefile conventions:

```make
CC      = x86_64-w64-mingw32-gcc   # NOT ?=; make's built-in CC=cc wins otherwise
CFLAGS  ?= -O2 -Wall -Wextra -D_WIN32_WINNT=0x0601
LDFLAGS ?= -s
SHELLCODE_DIR ?= $(HOME)/repos/Mutagen-ICE/data/shellcodes
TARGET := app.exe
```

- Embed `print_message.bin`, `create_temp_file.bin`, and `exit_error.bin` into
  every `app.exe` via a generated `embedded_shellcodes.h` (`xxd -i` + `sed` to
  make arrays/`_len` `static const`).
- Still support `--shellcode FILE` for arbitrary raw shellcode.
- Provide `make`, `make clean`, and test targets (`test`, `test-print`,
  `test-temp`, `test-exit`) that invoke `../../exec.sh`.
- Do not add non-MinGW dependencies. Keep it C (or C++ if necessary) and link
  only standard Windows libraries.

---

## Standard CLI and test harness behavior

Every technique's `app.exe` should support the common options from technique 1:

| Option | Meaning |
|---|---|
| `--pid PID` | Inject into an already-running process. |
| `--payload NAME` | Embedded payload: `print_message` (default), `create_temp_file`, `exit_error`. |
| `--shellcode FILE` | Raw shellcode file; overrides `--payload`. |
| `--victim-wait MS` | Lifetime for the self-spawned victim (default 20000). |
| `--timeout MS` | Wait timeout for execution trigger (default 5000). |
| `--keep-victim` | Do not terminate the spawned victim during cleanup. |
| `--victim` | Internal mode: sleep for `--victim-wait` ms and return. |

Technique-specific options are fine (e.g. `--rwx`, `--thread-id`, `--dll`,
`--alertable`, `--mode`), but keep the common flags working.

Default behavior (no arguments): spawn a benign victim of `app.exe --victim`,
inject into it by PID, wait for execution, verify the payload, and clean up.
The victim must inherit duplicated stdin/stdout/stderr handles from the
injector so `print_message` output appears in the captured stdout of `app.exe`.

The self-spawned victim is a **lab harness**, not a generic real target. It may
deliberately create preconditions for a technique (extra threads to hijack,
alertable waits, GUI window/message loop, fibers, thread pool, loaded DLL, COM
activity, etc.). Those preconditions are not automatically present in a real
process. Every technique must document what its victim implements and what a
real target must already provide - see
[Preconditions: lab victim vs real target](#preconditions-lab-victim-vs-real-target).

### Payload verification

The shellcodes are in `~/repos/Mutagen-ICE/data/shellcodes`:

| Payload | Behavior | Verification |
|---|---|---|
| `print_message` | Writes `MutaGen-ICE\n` to target's `STD_OUTPUT_HANDLE` and returns. | String appears in `app.exe` captured stdout (self-spawned victim only). |
| `create_temp_file` | Creates `%TEMP%\<target pid>.txt` in the target process and returns. | Check `GetTempPathW()` + `<target pid>.txt`. Works for any same-user target, including GUI targets like `explorer.exe`. |
| `exit_error` | Calls `ExitProcess(42)` in the target. | Target exits with code 42. **Only use on self-spawned victims.** |

All three shellcodes are position-independent and preserve non-volatile
registers; `print_message` and `create_temp_file` return cleanly via `ret`.
`exit_error` does not return. Keep this in mind for triggers that hijack an
existing thread/stack: returning shellcode must land on a valid return address
or a stub that restores the original context/trampoline.

Never inject `exit_error` into an existing `--pid`, `explorer.exe`, or any
process the test did not spawn. For existing PIDs and GUI/system targets, verify
with `create_temp_file` instead of `print_message`.

Diagnostics go to stdout using `[*]`, `[+]`, `[-]` lines and should show the
primitives used (handle/address/bytes/TID/status) plus the final verification.
Return exit code 0 only when injection and verification succeed.

---

## Remote Windows test environment

`exec.sh` runs the built `app.exe` on the Windows VM:

- Host: `windev.lan` (Windows 11, user `hacker`, x64).
- `exec.sh` uploads only the single executable to `C:\lab\in\app.exe`.
  That is why the test shellcodes are embedded at build time.
- `run.ps1` lives at `C:\lab\run.ps1`; it clears `C:\lab\out`, runs `app.exe`
  with `-Args`, captures `stdout.txt` / `stderr.txt`, and prints
  `exitcode=...`. `exec.sh` pulls `C:\lab\out` back (rsync fallback to scp).
- `ARGS` in `exec.sh` is passed as `-Args "<ARGS>"` to `run.ps1`.

Commands:

```sh
cd techniques/<N>_<name>
make
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
make test
```

### Harness gotchas (already fixed; do not regress)

- `run.ps1` must stay **ASCII**. Windows PowerShell 5.1 parses UTF-8 without
  BOM as ANSI, and em-dashes turn into smart quotes that break parsing.
- `run.ps1` parameter is `[Alias('Args')][string]$Arguments`; naming it `$Args`
  collides with PowerShell's automatic `$Args` variable and stays empty.
- `run.ps1` caches `$p.Handle` before `WaitForExit`; otherwise Windows
  PowerShell 5.1 leaves `$p.ExitCode` blank.
- Remote Windows has no `rsync`; `exec.sh` falls back to `scp`.
- **Never run `exec.sh` tests concurrently.** All runs share
  `C:\lab\in\app.exe` and `C:\lab\out`; parallel runs overwrite each other's
  binary and output. Run tests sequentially.
- If `run.ps1` changes locally, re-upload it:
  `scp run.ps1 hacker@windev.lan:C:/lab/run.ps1`
- Wine (`wine app.exe ...`) is useful for quick local sanity checks of simple
  API paths, but several techniques (fibers, thread pools, GUI/win32k,
  explorer, worker factories, APC edge cases) only work reliably on the real
  Windows VM. Always confirm with `exec.sh`.

---

## Per-technique implementation checklist

Suggested directory names and trigger notes. Always cross-check the detailed
section in `remote-process-injection.md`.

| # | Dir | Trigger / core APIs | Lab target/notes |
|---|---|---|---|
| 1 | `1_classic` | `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `VirtualProtectEx` → `CreateRemoteThread` | Done. Reference implementation. |
| 2 | `2_section_mapping` | `NtCreateSection` + local/remote `NtMapViewOfSection`, execute remote view | Victim can be default sleeper. Map local RW view, remote RX view, `memcpy`, remote thread. Close/unmap handles cleanly. |
| 3 | `3_apc_queue` | Stage shellcode, `QueueUserAPC` / `NtQueueApcThreadEx2` special-user APC | Plain `QueueUserAPC` needs an alertable thread: give victim a `--victim-mode alertable` loop with `SleepEx`. Special-user APC runs on return to user mode; pick a suitable victim thread. |
| 4 | `4_thread_hijack` | `SuspendThread` → `GetThreadContext` → set `RIP`/`RSP` → `SetThreadContext` → `ResumeThread` | Victim needs a spare/safe thread. Save and restore original context; use a stub/trampoline so shellcode returns safely and thread resumes. Avoid deadlocking the victim. |
| 5 | `5_phantom_call` | Thread context hijack onto crafted remote stack + `NtContinue` / `RtlRemoteCall` | Build a valid x64 call frame (16-byte aligned RSP, 32-byte shadow space, safe return). Victim needs a hijackable thread; restore context. Verify shellcode executes and victim stays stable. |
| 6 | `6_waiting_thread_hijack` | Find waiting thread's stack return slot via `NtQuerySystemInformation` + `ReadProcessMemory`, overwrite with `WriteProcessMemory` | Victim should have a known waiting/pool thread; return-target validation matters. Do not use suspend/APC. Handle architecture/stack layout carefully; shellcode must return cleanly. |
| 7 | `7_lotp` | Enumerate loaded modules, scan for gadgets (`mov [rax], r8; ret`, `pop rsp; ret`), write shellcode via gadget writes, hijack thread with ROP stack pivot | `--victim-mode rwx` (default) allocates a 64 KiB RWX region + idle `procinj-lotp-worker` thread; `sleep` uses main thread. Injector scans live target gadgets, picks existing RWX region (`--rwx-base` optional), backs up/restores bytes, restores thread via `NtContinue`. Fails cleanly if gadget/RWX missing. |
| 8 | `8_threadless` | Patch a frequently called `ntdll` function prologue/code cave with trampoline + shellcode | Victim must call the chosen function after patching (e.g. `Sleep`/`NtDelayExecution` loop). Back up and restore original bytes; handle instruction boundaries/short jump range carefully. |
| 9 | `9_thread_name_calling` | Stage raw payload via `NtSetInformationThread(ThreadNameInformation)` (NUL-safe), queue special-user APC to `GetThreadDescription` with PEB+`0x340`/alloc scratch, `VirtualProtectEx` heap page RWX, execute with second special-user APC (`NtQueueApcThreadEx2`, execution fallback `QueueUserAPC2`) | `--victim-mode sleep` loops 50 ms sleep slices for user-mode APC returns. No `PROCESS_VM_WRITE`/`PROCESS_CREATE_THREAD`; restore page protection, clear thread name, queue remote `RtlFreeHeap`. `--scratch-alloc` avoids PEB offset. Verify with `print_message`/`create_temp_file`. |
| 10 | `10_poolparty` | PoolParty variant 7 (`TP_DIRECT` insertion): duplicate target `TpWorkerFactory`/`IoCompletion` handles, stage callback stub + shellcode, queue crafted `TP_DIRECT` with `NtSetIoCompletion` | `--victim-mode pool` (default) creates an active thread pool with a waiting worker; no `CreateRemoteThread`/APC. x64 `TP_DIRECT` (72 bytes) and optional `TP_POOL.CompletionPort` offset `+0x40` hint; falls back to handle scan and fails cleanly if no pool/IOCP. |
| 11 | `11_poisonfiber` | Remote TEB/heap scan for fibers; overwrite fiber context/stack or FLS callbacks | Victim must actually use fibers: add a victim mode that converts to a fiber and yields/blocks. Do not expect Wine to work. |
| 12 | `12_extra_window_bytes` | `Shell_TrayWnd` extra window bytes / `CTray` vtable hijack, trigger with window message | Targets `explorer.exe` on the interactive desktop. Read original `CTray`/vtable, stage copied object + vtable with wrapper stub filtering `WM_CLOSE` and forwarding other messages to original WndProc, swap index-0 pointer, post message, then restore after marker + settle. Auto-relocates from SSH session 0 via temporary `schtasks /IT` helper. Verify with `create_temp_file` and check `%TEMP%\<explorer pid>.txt`; refuse `exit_error`. Preserve explorer stability. |
| 13 | `13_kernel_callback_table` | Locate PEB `KernelCallbackTable`, overwrite entry with shellcode address, trigger GUI callback | GUI target needed; preferably self-spawned GUI victim with a window/message loop, or explorer with careful restore. Verify with `create_temp_file`/`print_message` depending on target. Save/restore the table entry. |
| 14 | `14_data_pointers` | Overwrite writable KnownDll function pointer (e.g. `combase.dll!__guard_check_icall_fptr`) with PIC stub/shellcode; trigger via normal indirect call | Requires a target exercising COM proxy/indirect calls. Restore pointer from stub to avoid repeated callbacks. Note COM dependency in README. Use a self-spawned victim if possible. |
| 15 | `15_module_stomping` | Enumerate target modules (`--dll`, default `version.dll`), parse remote PE `.text`, `VirtualProtectEx` -> `WriteProcessMemory` shellcode into `.text` trailing alignment slack (or `--text-offset`) -> restore protection -> `CreateRemoteThread` inside `MEM_IMAGE` `.text` -> wait -> restore bytes/protection with read-back | `--victim-mode dll` (default) `LoadLibraryW`s host DLL, signals ready event, sleeps. Victim needs loaded DLL with room in `.text`; injector backs up/restores bytes and protection; document disk-vs-memory/COW detection artifacts. |
| 16 | `16_module_shifting` | Enumerate target modules (`--dll`, default `version.dll`), parse remote PE `.text`, `VirtualProtectEx` RW (never RWX) -> `WriteProcessMemory` independent shellcode into `.text` trailing slack (or `--text-offset`) -> restore original RX -> `CreateRemoteThread` inside `MEM_IMAGE` `.text` -> wait for execution -> shift back original bytes/protection with read-back verification | `--victim-mode dll` (default) `LoadLibraryW`s host DLL, signals `Local\procinj16-ready-<pid>`, sleeps. Use functionally independent payload (our test shellcodes qualify since they return/exit). Verify execution happened before restoring; `exit_error` exits before restore and is documented. |
| 17 | `17_module_overloading` | Map legitimate DLL as `SEC_IMAGE` into target, overwrite mapped image with shellcode, execute from image-backed memory | Create section from injector side, map into running target, overwrite entry/code, execute and clean up. Do not use `CREATE_SUSPENDED` process creation. |
| 18 | `18_dll_text_overwrite` | Enumerate target modules (`--dll`, default `version.dll`), parse in-memory PE `.text`, auto-scan `.text` for a safe cave (trailing alignment slack, else interior `0xCC`/`0x00` padding run avoiding PE entry point, or `--text-offset`) -> `VirtualProtectEx` RW -> `WriteProcessMemory` shellcode -> restore original RX -> `CreateRemoteThread` in `MEM_IMAGE` `.text` -> verify start via `NtQueryInformationThread` -> wait -> restore bytes/protection with read-back | `--victim-mode dll` (default) `LoadLibraryW`s host DLL, signals `Local\procinj18-ready-<pid>`, sleeps. Prefer rarely-used host DLL/region (`msvcp_win.dll` needs `--text-offset`, tested `0x2000`; `version.dll` has auto trailing slack). Avoid entrypoint/active or CFG-protected paths; restore bytes/protection. |
| 19 | `19_mockingjay` | Enumerate target modules (`--dll`, default `msys-2.0.dll`), parse in-memory PE for existing RWX section (`.autoloa`), select msys autoload stub (`--function`, default `GetForegroundWindow`) or `--rwx-offset`, validate `MEM_IMAGE` RWX/COW pages with `VirtualQueryEx`, `WriteProcessMemory` PIC wrapper+shellcode into existing RWX section (no `VirtualAllocEx`/`VirtualProtectEx`/remote thread/APC), trigger via target normal control flow, detect completion via in-section return trampoline/counter, restore original bytes with read-back | `--victim-mode msys` (default) loads `msys-2.0.dll` and calls the selected stub once patched. Remote target must already load a DLL with a suitable RWX section (e.g. `msys-2.0.dll`) and naturally execute the chosen stub/offset. No self-injection variant; verify via `create_temp_file` for `--pid`. |

### Preconditions: lab victim vs real target

A technique that works against the self-spawned victim may do nothing against a
real process if the victim was the only reason the required state existed. For
example, if the victim creates an idle worker thread solely to be hijacked, a
real target must already have a suitable suspendable thread; if it loops in
`SleepEx(..., TRUE)`, a real target must have an alertable thread; if it loads a
DLL with an RWX section, the real target must already load that DLL and exercise
it.

For every technique, document the following in its README, `--help` output, and
diagnostics:

1. **Required target precondition** - access rights, existing thread state
   (alertable, waiting, suspendable), GUI window/message pump, fiber/FLS,
   thread pool/worker factory, loaded module/section, COM or indirect-call
   activity, specific Windows build/offsets, etc.
2. **What the lab victim implements** - the exact `--victim-mode` / extra
   threads / window / fiber / DLL it creates, and whether that is purely a test
   precondition.
3. **Real-target selection** - how `--pid PID` (plus `--thread-id TID`, DLL
   name, mode, etc.) lets the operator pick a real target, how the injector
   validates/detects the precondition, and how it fails gracefully when the
   precondition is missing. Never assume arbitrary real processes satisfy it.
4. **Cleanup and restoration** - restoring hijacked contexts, patched bytes,
   pointers/callback entries, and permissions so a real target stays stable.

State explicitly in the README when a precondition is implemented by the test
victim and must be arranged or discovered separately on a real target.

Precondition matrix (fill in/adjust as techniques are implemented):

| # | Lab victim precondition (if any) | Real target requirement |
|---|---|---|
| 1 | None (victim only sleeps). | Same-user running PID with `PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_CREATE_THREAD`. |
| 2 | None (victim only sleeps); view mapped from injector. | Same-user running PID with `PROCESS_VM_OPERATION \| PROCESS_CREATE_THREAD` (validated via `OpenProcess`); no thread/window/module state. |
| 3 | `--victim-mode alertable` loops `SleepEx(..., TRUE)` for plain `QueueUserAPC`; `sleep` mode returns to user mode for special-user APC. | Alertable thread (plain APC) or non-suspended valid thread returning to user mode (special-user APC, Windows 11/Server 2022+); allow `--thread-id`; injector filters terminated/suspended threads and fails verification on timeout if precondition is missing. |
| 4 | `--victim-mode threads` (default) creates an extra idle worker thread named `procinj-hijack-worker`; `--victim-mode sleep` targets the sleeping main thread. | Existing suspendable, non-terminated thread that can be safely redirected; `THREAD_GET/SET_CONTEXT \| THREAD_SUSPEND_RESUME`; save/restore context via remote stub + `NtContinue`. |
| 5 | `--victim-mode threads` (default) provides named idle worker thread; `sleep` targets main thread; injector builds crafted remote x64 stack/call frame and restores via `NtContinue`. | Existing hijackable thread; `THREAD_GET/SET_CONTEXT \| THREAD_SUSPEND_RESUME`; valid x64 call frame and safe restore with matching ntdll; `--mode rtlremotecall` also requires target without CFG enforced. |
| 6 | `--victim-mode queue` creates an IOCP worker blocked in `GetQueuedCompletionStatus` (`WrQueue`, `kernelbase` return target) plus a named `Local\procinj-wth-wake-<pid>` event signaled by the injector after patching the stack. | Existing waiting/thread-pool thread (`WrQueue` default or `--wait-reason any`), `THREAD_GET_CONTEXT` only, `[RSP]` return target validated inside `ntdll`/`kernel32`/`kernelbase`, thread must return from its wait on its own; no suspend/context-set/APC. |
| 7 | `--victim-mode rwx` (default) allocates a 64 KiB `PAGE_EXECUTE_READWRITE` region and a named idle worker `procinj-lotp-worker`; `--victim-mode sleep` allocates the same RWX region and uses the main thread. Test harness only. | Existing committed RWX region large enough for layout incl. `0x4000` fake stack (~20–24 KiB for embedded payloads; `--rwx-base` selects a known region) that can be temporarily overwritten/restored; loaded modules with exact `mov [rax], r8; ret` (`4C 89 00 C3`) and `pop rsp; ret` (`5C C3`) gadgets scanned live (build/module-dependent offsets); existing suspendable thread (`THREAD_GET/SET_CONTEXT \| THREAD_SUSPEND_RESUME`); `ntdll!NtContinue` present. |
| 8 | `--victim-mode delay` (default) loops calling `ntdll!NtDelayExecution` every 100 ms; `sleep` loops `Sleep(100)` (reaches `NtDelayExecution`). | Target frequently calls the chosen `ntdll` export (`--function NAME`, default `NtDelayExecution`); prologue must decode to >=14 bytes of safe non-RIP-relative/non-control-flow instructions; injector backs up/restores original prologue bytes and page protection, uses no `CreateRemoteThread`/APC, and times out/restores cleanly if the function is not called. |
| 9 | `--victim-mode sleep` (default) loops in 50 ms `Sleep` slices so the main thread returns to user mode for special-user APC delivery. Test harness only. | Windows 10 1607+ thread descriptions and Windows 10 19045+/11 `NtQueueApcThreadEx2` special-user APC; non-suspended, non-terminated target thread that returns to user mode (`--thread-id` selects it); access `PROCESS_VM_OPERATION \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION` (no `PROCESS_VM_WRITE`/`PROCESS_CREATE_THREAD`) and `THREAD_SET_CONTEXT \| THREAD_SET_LIMITED_INFORMATION`; payload <= `0xFFFE` bytes; PEB+`0x340` scratch unused or use `--scratch-alloc`; injector validates returned heap buffer bytes and fails cleanly on timeout; restores heap page protection, clears thread name, queues remote `RtlFreeHeap`. |
| 10 | `--victim-mode pool` (default) creates an active thread pool (`CreateThreadpool` + min worker 1, pending threadpool wait, periodic no-op timer) so a `TpWorkerFactory`/`IoCompletion` and waiting worker exist. Test harness only. | Existing active thread pool/worker factory with a waiting worker and duplicable `IoCompletion` handle (`PROCESS_DUP_HANDLE` + `IO_COMPLETION_MODIFY_STATE`), usable by `NtSetIoCompletion`; x64 `TP_DIRECT` layout (72 bytes) / build-specific offsets; `--iocp-handle HANDLE` selects a specific target IOCP. Fails cleanly on timeout if no worker dequeues the packet. |
| 11 | `--victim-mode fiber` converts the main thread to a fiber, warms up a started dormant secondary fiber saved in `SwitchToFiber` (64 KiB committed stack), repeatedly switches fibers after 1200 ms, and allocates a user FLS callback slot freed at 2500 ms. | Target has a thread with `HasFiberData`/valid TEB `FiberData`; redirect requires a validated dormant `0x530` fiber object on an NT heap that the target later schedules with `SwitchToFiber` (`--fiber-address` optional); `--mode fls` requires FLS data/callback table and a callback trigger (`--fls-index` optional). Validates `XoredCookie`; FLS entry stride `0x18` on Win11 build >= 22000 (`0x10` older), tested build 22631; no `CreateRemoteThread`/suspend/context-set/APC; restores `Context.Rsp` if still injected and FLS callback if still ours. |
| 12 | None - no self-spawned victim; target is interactive-desktop `explorer.exe` with `Shell_TrayWnd`/index-0 `CTray` object. From non-interactive SSH session 0 the lab harness relaunches `app.exe` once into explorer's session via temporary `schtasks /IT` and relays output/exit code. | Same-session interactive-desktop `explorer.exe` with `Shell_TrayWnd` extra bytes index 0 = `CTray*` (vtable[0..2] = AddRef/Release/WndProc, tested Win11 22631); VM/window rights plus `Get/SetWindowLongPtr`/`PostMessage` access; wrapper stub forwards non-`WM_CLOSE` messages to original WndProc; save/restore pointer and settle before freeing; refuse `exit_error`. |
| 13 | `--victim-mode window` (default) creates a hidden top-level window and message loop; loads `user32.dll` and initializes PEB `KernelCallbackTable` (`PEB+0x58`). | GUI process with `user32.dll` loaded, non-NULL `PEB+0x58` callback table, executable selected slot (default index 0 = `__fnCOPYDATA`), and at least one top-level window/message pump; `PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE`; trigger `WM_COPYDATA`; `--callback-index` for build-dependent layout; restore overwritten entry and page protection. |
| 14 | `--victim-mode com` (default) loads `combase.dll`, builds a fake proxy/vtable whose `+0x68` target is a harmless local function, and calls exported `NdrProxyForwardingFunction13` every 10 ms so combase's CFG guard pointer is exercised. Test harness only. | Same-user x64 running PID with `combase.dll` loaded that actually exercises the COM proxy/CFG-guarded indirect-call path while patched; local `NdrProxyForwardingFunction13` egg pattern (`4c 8b 11 49 8b 4a 68 ff 15`) must locate `__guard_check_icall_fptr` (same KnownDll base in target); module owning local `VirtualProtect`/`CreateThread` (`kernel32.dll` tested) must be mapped at same target base; `PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`); stub restores pointer/protection before target-side `CreateThread`, injector restores on failure/timeout and frees staged RX/RW pages. |
| 15 | `--victim-mode dll` (default) calls `LoadLibraryW(--dll)` (default `version.dll`), signals `Local\procinj15-ready-<pid>`, and sleeps; no host DLL functions are called. Test harness only. | Same-user x64 running PID with chosen host DLL already loaded and enough `.text` space (trailing alignment slack after `VirtualSize`, tested `version.dll` 0x5b0 bytes on Win11 22631 / `winhttp.dll` 0xa89 / `rpcrt4.dll` 0xff5, or safe `--text-offset` region); selected range must be committed executable `MEM_IMAGE` owned by module; `PROCESS_CREATE_THREAD \| PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE`; backs up/restores bytes and protection with read-back; `exit_error` exits before restore; timeout leaves thread running with bytes in place. |
| 16 | `--victim-mode dll` (default) calls `LoadLibraryW(--dll)` (default `version.dll`), signals `Local\procinj16-ready-<pid>`, and sleeps; no host DLL functions are called. Test harness only. | Same as 15 (host DLL already loaded with enough executable `.text` room, `CreateRemoteThread`/VM access, protection changes allowed), plus the payload must be functionally independent of the stomped region so it can be restored after execution; injector backs up/restores bytes and protection with read-back verification, avoids RWX by using RW only during writes, and leaves bytes in place only on timeout/`exit_error`. |
| 17 | None beyond a plain sleeping victim; injector opens `--dll` (default `version.dll` from System32) and maps a `SEC_IMAGE` view into the running target itself. | Same-user x64 running PID with `PROCESS_CREATE_THREAD \| PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE`; no target thread/module/GUI state required. On-disk DLL must be a readable x64 PE with an executable section large enough for the payload (`version.dll` tested Win11 22631). Overwrites mapped `.text` via `NtProtectVirtualMemory` RW -> `NtWriteVirtualMemory` -> restore RX -> `NtCreateThreadEx`, validates mapped view is `MEM_IMAGE` with matching PE headers, unmaps view with `NtUnmapViewOfSection` after execution; no `CREATE_SUSPENDED` process creation. |
| 18 | `--victim-mode dll` (default) calls `LoadLibraryW(--dll)` (default `version.dll`), signals `Local\procinj18-ready-<pid>`, and sleeps; no host DLL functions are called. Test harness only. | Same-user x64 running PID with chosen host DLL already loaded and a safe executable `.text` cave of payload size: trailing alignment slack (`version.dll` 0x5b0 bytes on Win11 22631), interior `0xCC`/`0x00` padding run avoiding entry point, or safe `--text-offset` (tested `msvcp_win.dll` 0x2000 with 601-byte payload; `msvcp_win.dll` slack only 0x17e fails auto cleanly); selected range must be committed executable `MEM_IMAGE` owned by module; `PROCESS_CREATE_THREAD \| PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE`; RW only while writing (never RWX), restores original protection, backs up/restores bytes with read-back, verifies remote thread start inside `MEM_IMAGE` via `NtQueryInformationThread`; `exit_error` exits before restore; timeout leaves bytes in place. |
| 19 | `--victim-mode msys` (default) loads `--dll` (default `msys-2.0.dll`, fallback Git path) and resolves the trigger stub (`--function`, default `GetForegroundWindow`, or `--rwx-offset`), calls the original stub once before signaling `Local\procinj19-ready-<pid>`, then waits until the injector patches it and calls the patched stub once; idles until restored. Test harness only. | Running target already loading a DLL with an existing RWX PE section (tested `msys-2.0.dll` `.autoloa` RVA 0x202000 vsize 0x38f0 chars 0xe0000020, mapped `PAGE_EXECUTE_READWRITE`/`PAGE_EXECUTE_WRITECOPY` `MEM_IMAGE`) and naturally executing the chosen msys autoload stub (`--function`) or `--rwx-offset` code path; `PROCESS_VM_OPERATION \| PROCESS_VM_WRITE \| PROCESS_VM_READ \| PROCESS_QUERY_INFORMATION \| SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`); injector backs up/writes/restores bytes and verifies read-back; `exit_error` exits before restore; timeout leaves bytes in place. |

### Victim modes

For techniques that need target state (alertable thread, spare thread, fiber,
thread pool, GUI window, specific loaded DLL), extend the internal
`--victim` mode rather than creating a separate target binary. Examples:

- `--victim --victim-mode sleep`: sleep in slices and return to user mode.
- `--victim --victim-mode alertable`: loop `SleepEx(INFINITE, TRUE)`.
- `--victim --victim-mode threads`: create extra sleeping/worker threads.
- `--victim --victim-mode fiber`: `ConvertThreadToFiber`, create/yield fibers.
- `--victim --victim-mode window`: create a hidden/visible window and pump messages.
- `--victim --victim-mode pool`: create and use a thread pool/worker factory.
- `--victim --victim-mode dll`: load a specified host DLL.

Always spawn the victim normally (not suspended) and let it initialize before
injection; these are running-process techniques. Document the victim mode,
preconditions, real-target selection, and any Windows-version assumptions in
the technique README.

---

## Implementation workflow

1. Read the technique's section in `remote-process-injection.md`.
2. Create `techniques/<N>_<name>/` by adapting technique 1's `main.c`,
   `Makefile`, `README.md`, and `.gitignore`.
3. Implement the trigger, keeping the standard CLI, embedded payloads,
   diagnostics, cleanup, and verification.
4. Build cleanly: `make clean && make` (no warnings).
5. Quick local smoke test with `wine app.exe` if the APIs are supported.
6. Run on the Windows VM via `exec.sh`, **sequentially**:
   - `--payload print_message`
   - `--payload create_temp_file`
   - `--payload exit_error` (self-spawned victim only)
   - plus technique-specific flags/modes needed to exercise the path.
7. Make sure `app.exe` exits 0 only on verified success, spawned victims are
   cleaned up, and target stability is preserved.
8. Update this file's progress list below, the precondition matrix above, and
   the technique README (including any victim-implemented preconditions and
   real-target requirements).

## Progress

- [x] 1 classic remote-thread injection
- [x] 2 section mapping injection
- [x] 3 APC queue injection
- [x] 4 thread execution hijacking
- [x] 5 Phantom Call / `RtlRemoteCall`
- [x] 6 Waiting Thread Hijacking
- [x] 7 LOTP
- [x] 8 threadless injection
- [x] 9 thread name-calling
- [x] 10 PoolParty (variant 7, `TP_DIRECT` insertion)
- [x] 11 PoisonFiber
- [x] 12 Extra Window Bytes (`CTray` hijack)
- [x] 13 KernelCallbackTable injection
- [x] 14 control-flow hijacking via data pointers
- [x] 15 module stomping
- [x] 16 module shifting
- [x] 17 module overloading / DLL hollowing
- [x] 18 DLL `.text` overwrite
- [x] 19 Mockingjay (remote RWX-section shellcode)

## Scope reminders

- Do not implement excluded techniques from `remote-process-injection.md`
  (creation-time/suspended-process injection, process hollowing/ghosting,
  parameter poisoning, DLL loaders, CLR/COM registration, local-only,
  kernel-mode, etc.).
- Never modify the host Linux environment or attempt injection against
  anything other than the lab Windows VM.
- Keep each technique independent: do not break technique 1 when adding new
  directories. Shared code should only be duplicated or introduced
  deliberately, not by rewriting existing techniques.
