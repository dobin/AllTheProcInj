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
| 7 | `7_lotp` | Enumerate loaded modules, scan for gadgets, write shellcode via gadget writes, hijack thread with ROP stack pivot | Needs victim with loaded modules and ideally an existing RWX/JIT region. Module/gadget offsets vary by Windows build; implement robust scanning and report failure if not found. |
| 8 | `8_threadless` | Patch a frequently called `ntdll` function prologue/code cave with trampoline + shellcode | Victim must call the chosen function after patching (e.g. `Sleep`/`NtDelayExecution` loop). Back up and restore original bytes; handle instruction boundaries/short jump range carefully. |
| 9 | `9_thread_name_calling` | Stage payload via `SetThreadDescription`/`GetThreadDescription`, execute with special-user APC (`NtQueueApcThreadEx2`/`QueueUserAPC2`) | Needs a valid target thread; avoid `PROCESS_VM_WRITE` if demonstrating the technique. Verify with `print_message`/`create_temp_file`. |
| 10 | `10_poolparty` | Worker-factory/thread-pool manipulation (PoolParty variants) | Hardest structurally; version-specific offsets. Pick a simple variant first, document Windows build assumptions, and verify with self-spawned victim that has a thread pool. |
| 11 | `11_poisonfiber` | Remote TEB/heap scan for fibers; overwrite fiber context/stack or FLS callbacks | Victim must actually use fibers: add a victim mode that converts to a fiber and yields/blocks. Do not expect Wine to work. |
| 12 | `12_extra_window_bytes` | `Shell_TrayWnd` extra window bytes / `CTray` vtable hijack, trigger with window message | Targets `explorer.exe` on the interactive desktop. Read original `CTray`/vtable, write modified copy, swap pointer, post message, then restore. Verify with `create_temp_file` and check `%TEMP%\<explorer pid>.txt`; never use `exit_error`. Preserve explorer stability. |
| 13 | `13_kernel_callback_table` | Locate PEB `KernelCallbackTable`, overwrite entry with shellcode address, trigger GUI callback | GUI target needed; preferably self-spawned GUI victim with a window/message loop, or explorer with careful restore. Verify with `create_temp_file`/`print_message` depending on target. Save/restore the table entry. |
| 14 | `14_data_pointers` | Overwrite writable KnownDll function pointer (e.g. `combase.dll!__guard_check_icall_fptr`) with PIC stub/shellcode; trigger via normal indirect call | Requires a target exercising COM proxy/indirect calls. Restore pointer from stub to avoid repeated callbacks. Note COM dependency in README. Use a self-spawned victim if possible. |
| 15 | `15_module_stomping` | Overwrite loaded DLL `.text` with shellcode, execute from module-backed memory | Victim needs a loaded DLL with room in `.text`; add `--victim-mode` if needed. Back up bytes, restore afterwards, and document detection artifacts (disk-vs-memory mismatch). |
| 16 | `16_module_shifting` | Module stomping + restore original bytes/permissions after execution | Use functionally independent payload (our test shellcodes qualify since they return/exit). Verify execution happened before restoring. |
| 17 | `17_module_overloading` | Map legitimate DLL as `SEC_IMAGE` into target, overwrite mapped image with shellcode, execute from image-backed memory | Create section from injector side, map into running target, overwrite entry/code, execute and clean up. Do not use `CREATE_SUSPENDED` process creation. |
| 18 | `18_dll_text_overwrite` | Find safe `.text` region in loaded DLL, change protection, write shellcode, restore RX, remote thread there | Prefer a rarely-used host DLL/region; back up and restore bytes. Verify thread starts inside `MEM_IMAGE`. Avoid CFG-protected/active code paths. |
| 19 | `19_mockingjay` | Write shellcode into existing RWX section of a loaded DLL and trigger via normal control flow | Remote target must already load a DLL with a suitable RWX section (e.g. `msys-2.0.dll`). No self-injection variant; target must be a running process with that module loaded. Verify via `create_temp_file`. |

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
| 4 | Victim mode creates extra idle thread(s) to suspend/hijack. | Existing suspendable thread that can be safely redirected; save/restore context. |
| 5 | Victim mode provides a hijackable thread; injector builds the remote call stack. | Existing hijackable thread; `THREAD_GET/SET_CONTEXT`, valid x64 call frame, safe restore. |
| 6 | Victim mode creates a thread blocked in a known wait with a suitable return address on its stack. | Existing waiting/thread-pool thread; stack walking and return-target validation. |
| 7 | Victim has loaded modules, preferably an existing RWX/JIT region for staging. | Compatible gadgets in loaded modules and an existing RWX region; build-specific offsets. |
| 8 | Victim mode calls the chosen `ntdll` function repeatedly (e.g. `Sleep`/`NtDelayExecution`). | Target frequently calls the patched function; backup/restore original bytes. |
| 9 | Victim has at least one thread for special-user APC delivery. | Valid target thread; staging via thread description (no `PROCESS_VM_WRITE`). |
| 10 | `--victim-mode pool` creates/uses a thread pool/worker factory. | Compatible thread pool/worker factory; Windows-build-specific structure offsets. |
| 11 | `--victim-mode fiber` converts to a fiber and yields/blocks. | Target already uses fibers / has dormant fibers and FLS callbacks. |
| 12 | None - target must be `explorer.exe` with `Shell_TrayWnd`/`CTray`. | Interactive-desktop `explorer.exe`; save/restore `CTray` pointer; never use `exit_error`. |
| 13 | `--victim-mode window` creates a GUI window and message loop (or use explorer). | GUI process with a callback table and a message trigger; restore overwritten entry. |
| 14 | `--victim-mode com` performs COM proxy/indirect calls that hit the target pointer. | Target exercises the CFG/COM proxy pointer; known DLL layout; restore pointer. |
| 15 | Victim mode loads a chosen host DLL with free `.text` space. | Target already has a suitable DLL and enough `.text` space; backup/restore bytes. |
| 16 | Same host DLL as 15, plus backup/restore after execution. | Same as 15; payload must be independent of the stomped region so it can be restored. |
| 17 | None beyond a running target; injector maps a legitimate DLL image section into it. | Running PID with VM/section rights; do not use `CREATE_SUSPENDED` creation-time tricks. |
| 18 | Victim mode loads a chosen DLL with a safe `.text` region. | Target with loaded host DLL and protectable/writable `.text` region; restore bytes/protection. |
| 19 | Victim mode loads a DLL with an existing RWX section (e.g. `msys-2.0.dll`) and exercises it. | Running target already loading a DLL with a suitable RWX section and triggering normal control flow. |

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
- [ ] 4 thread execution hijacking
- [ ] 5 Phantom Call / `RtlRemoteCall`
- [ ] 6 Waiting Thread Hijacking
- [ ] 7 LOTP
- [ ] 8 threadless injection
- [ ] 9 thread name-calling
- [ ] 10 PoolParty
- [ ] 11 PoisonFiber
- [ ] 12 Extra Window Bytes (`CTray` hijack)
- [ ] 13 KernelCallbackTable injection
- [ ] 14 control-flow hijacking via data pointers
- [ ] 15 module stomping
- [ ] 16 module shifting
- [ ] 17 module overloading / DLL hollowing
- [ ] 18 DLL `.text` overwrite
- [ ] 19 Mockingjay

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
