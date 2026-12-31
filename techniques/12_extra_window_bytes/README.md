# 12. Extra Window Bytes (`CTray` vtable hijack)

This technique implements the classic **Extra Window Bytes** / `CTray` vtable
hijack against `explorer.exe`'s `Shell_TrayWnd` window. It causes shellcode to
run from an existing window-message dispatch path without creating a remote
thread, queuing an APC, or hijacking a thread context:

1. `FindWindowW("Shell_TrayWnd", NULL)` finds the taskbar window (or
   `EnumWindows` filters by class/`--pid` when a PID is supplied).
   `GetWindowThreadProcessId` identifies the owning `explorer.exe` process.
2. `OpenProcess` with
   `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
   PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (no `PROCESS_CREATE_THREAD`).
3. `GetWindowLongPtrW(hwnd, 0)` reads extra window bytes index 0, which holds
   the original `CTray*` object pointer. `ReadProcessMemory` copies the object
   body and the first three `CTray` vtable entries (`AddRef`, `Release`,
   `WndProc`). The original object and its read-only vtable are not modified.
4. Two remote allocations are staged:
   - A `RW -> RX` page containing a small wrapper stub followed by the payload.
   - A `RW` page containing a copy of the original `CTray` object, a new
     3-entry vtable (`AddRef`/`Release` copied from the original, `WndProc`
     pointing to the wrapper stub) and a completion-marker state word. The
     copied object's vtable pointer is redirected to the new vtable.
5. `SetWindowLongPtrW(hwnd, 0, new_object)` swaps the extra window byte pointer
   to the new `CTray` object.
6. `PostMessageW(hwnd, WM_CLOSE, 0, 0)` triggers the hijacked vtable `WndProc`.
   The wrapper stub runs the payload once for `WM_CLOSE`, writes
   `state = DONE`, returns `0`, and forwards every other message to the
   original `CTray` `WndProc` with the original `CTray` object so explorer
   keeps processing unrelated window traffic normally.
7. Once the completion marker is observed, the injector restores extra window
   bytes index 0 to the original `CTray` pointer, waits a settle window for the
   current dispatch to finish calling `Release` on the staged object, then
   frees the staged buffers and verifies the payload side effect and explorer
   stability.

No `CreateRemoteThread`, `NtCreateThreadEx`, APC, thread suspension/context
hijack, or `VirtualProtectEx` on a target module is used. `VirtualProtectEx` is
called only on the staged remote page to transition it from `RW` to `RX`.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Completion marker observed (explorer has no inherited stdout, so the message text itself is not observable through `app.exe` stdout) |
| `create_temp_file` | Completion marker observed and `%TEMP%\<explorer pid>.txt` exists |
| `exit_error` | **Refused** with exit code 2; technique 12 targets `explorer.exe` and must never terminate it |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` to
select a specific target owning `Shell_TrayWnd`. Do not use `exit_error`
against explorer; the injector rejects it before touching the target.

## Build and test

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
make test            # runs create_temp_file and print_message via ../../exec.sh
make test-temp
make test-print
make test-exit       # demonstrates safe refusal of exit_error (app exit code 2)
```

Run tests sequentially (the remote harness shares `C:\lab\in\app.exe` and
`C:\lab\out`). `SHELLCODE_DIR` can be overridden if the payload `.bin` files
live elsewhere.

## Preconditions

### Required target precondition (real target)

- `explorer.exe` running on an interactive desktop session (same window
  station/desktop as the injector) with a live `Shell_TrayWnd` top-level window.
- `Shell_TrayWnd` extra window bytes index 0 must contain a valid `CTray`
  object pointer. Its first vtable entries are expected to be
  `vtable[0] = AddRef`, `vtable[1] = Release`, `vtable[2] = WndProc`
  (the `Shell_TrayWnd` class window procedure calls these through the object
  read from index 0).
- Same-user access with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
  PROCESS_QUERY_INFORMATION | SYNCHRONIZE`. The injector must also be able to
  call `GetWindowLongPtr`/`SetWindowLongPtr`/`PostMessage` on the window from
  the same session/desktop; UIPI/integrity-level isolation can block these.
- x64 Windows 10/11 layout assumption: extra-bytes index 0 points to the
  `CTray` object and the staged wrapper stub uses the x64
  `(this, hwnd, msg, wParam, lParam)` dispatch convention with `lParam` in the
  fifth argument slot. Tested on Windows 11 23H2 (build 22631). Explorer
  versions with different `Shell_TrayWnd`/`CTray` layout may fail validation or
  trigger delivery; the injector fails cleanly if the window, index-0 pointer,
  or vtable entries are missing.
- A returning payload (or the default embedded payloads other than the
  refused `exit_error`) is required so the wrapper can write the completion
  marker and return to the message wrapper cleanly.

### What the lab victim implements

None. Unlike the earlier techniques, this technique has no self-spawned
victim and no `--victim-mode`: the target is the real `explorer.exe` desktop.
`--victim` exists only as a harmless internal sleep helper for CLI
compatibility and is not used by normal operation.

**Non-interactive lab harness note:** the remote test harness runs commands
over SSH in session 0, where `Shell_TrayWnd` in explorer's interactive session
is not visible to window APIs. When `app.exe` detects that it is in a
non-interactive session (or that `--pid` is in another session), it relaunches
itself once with `--no-relocate` in the logged-on user's interactive session
through a temporary interactive scheduled task (`schtasks /Create ... /IT`),
redirects the child's stdout/stderr to temporary files, relays them back,
returns the child's exit code, and deletes the temporary task and files. This
relocation is a lab harness convenience only; on a real target the operator
would run the injector on the interactive desktop session directly. Use
`--no-relocate` to disable the fallback.

### Real-target selection and failure behavior

- Without `--pid`, the injector uses `FindWindowW("Shell_TrayWnd", NULL)` in
  the current session and derives the explorer PID from the window.
- With `--pid PID`, it enumerates top-level windows for class
  `Shell_TrayWnd` owned by that PID; if no such window exists, it reports the
  missing precondition and exits nonzero before opening the process.
- The injector validates the index-0 pointer, reads the copied object and
  vtable entries, checks all three pointers are non-NULL, and verifies the
  staged `SetWindowLongPtr`/`PostMessage`/marker/restore sequence. If no
  `WM_CLOSE` dispatch reaches the stub within `--timeout`, it restores the
  original pointer (when possible), frees only safe staged buffers, and exits
  nonzero.
- For an existing target verify with `create_temp_file` and check
  `%TEMP%\<explorer pid>.txt`; never rely on `print_message` stdout and never
  use `exit_error`.

## Cleanup and restoration

- The original `CTray` object and vtable in explorer are read-only inputs; the
  injector never writes to them or to explorer module code.
- The injector restores `SetWindowLongPtr(hwnd, 0, original_ctray)` as soon as
  the completion marker is observed (and on failure paths after the swap).
  It then waits `250 ms` so the in-flight dispatch finishes its `Release` call
  on the staged object before freeing the staged code/data allocations.
- It verifies `Shell_TrayWnd` is still a valid window, extra-bytes index 0 is
  the original `CTray*`, and the explorer process is still running before
  reporting success.
- If a returning payload is still executing at timeout (`state == RUNNING`),
  or if the original pointer cannot be restored, the injector intentionally
  leaves the staged buffers allocated and reports them rather than freeing
  memory that could still be in use.
- `exit_error` is refused for this technique so explorer cannot be killed by a
  test or mis-typed payload. The injector never terminates explorer itself.

## Options

```
--pid PID            target an existing process owning Shell_TrayWnd
--payload NAME       print_message (default) | create_temp_file
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim-helper lifetime for internal --victim (default 20000)
--timeout MS         wait for payload completion marker (default 5000)
--keep-victim        accepted for CLI compatibility; explorer is never terminated
--no-relocate        internal: disable automatic interactive-session relaunch
--victim             internal compatibility helper: sleep and exit
```

`--payload exit_error` is intentionally rejected with exit code 2.
