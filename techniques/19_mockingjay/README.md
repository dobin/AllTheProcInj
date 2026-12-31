# 19. Mockingjay (remote RWX-section shellcode)

`OpenProcess` -> enumerate the target's loaded modules and find a DLL with an
existing RWX PE section -> parse its in-memory PE headers -> select an existing
RWX section and trigger inside it -> `VirtualQueryEx` validation ->
`ReadProcessMemory` backup -> `WriteProcessMemory` shellcode directly into the
existing RWX section (no allocation, no protection change) -> wait for the
target's normal control flow to execute the overwritten stub -> restore the
original bytes with `WriteProcessMemory` and verify by read-back.

This is the **remote** Mockingjay variant only: the injector does not load the
vulnerable DLL into itself and does not allocate RWX memory, call
`VirtualProtectEx`, queue an APC, or create a remote thread. The target must
already be a running process with a suitable DLL loaded (e.g.
`msys-2.0.dll`) and must naturally execute the overwritten code.

## Mechanism and implementation

1. The injector resolves the payload and, without `--pid`, spawns the lab
   victim `app.exe --victim --victim-mode msys --dll msys-2.0.dll
   --function GetForegroundWindow --victim-wait MS`. The victim loads the DLL
   and signals a per-PID ready event (`Local\procinj19-ready-<pid>`). If
   `msys-2.0.dll` is not installed on the host, the injector extracts an
   embedded self-contained fixture DLL (`fixture_dll.c`/`fixture_dll.S`,
   `.autoloa` section characteristics `0xe0000020`, same autoload stub layout)
   to `%TEMP%` and passes that path to the victim instead, so the lab remains
   runnable on stock Windows without Git/MSYS. `--fixture-dll` forces the
   fixture even when msys is present; the temporary DLL is deleted on cleanup.
   With `--pid PID`, the target process is used as-is; the injector never loads
   a DLL into it.
2. It opens the target with `PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
   PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (no
   `PROCESS_CREATE_THREAD`) and locates the requested DLL (`--dll`, default
   `msys-2.0.dll`) through a Toolhelp module snapshot.
3. It reads the target's in-memory PE headers with `ReadProcessMemory` and
   iterates the PE sections for an existing RWX section (section
   characteristics include `MEM_READ | MEM_WRITE | MEM_EXECUTE`, e.g.
   `msys-2.0.dll`'s `.autoloa` section, characteristics `0xe0000020`).
   `--section NAME` optionally restricts selection to a named section.
4. Inside that section it locates the trigger:
   - `--function NAME` (default `GetForegroundWindow`) finds an msys autoload
     stub by name. Autoload stubs in `msys-2.0.dll`'s `.autoloa` section keep
     the ASCII function name at `stub + 0x2d` after a stable 16-byte stub
     prologue (`48 8b 05 1e 00 00 00 ff e0 48 8b 05 09 00 00 00`), so the
     injector scans the section and validates that pattern to derive the stub
     start; or
   - `--rwx-offset OFFSET` selects an explicit offset inside the RWX section
     and overrides `--function`.
5. Before writing anything, `VirtualQueryEx` validates the entire range is
   committed `MEM_IMAGE` owned by the selected module and is currently
   executable and writable: either `PAGE_EXECUTE_READWRITE` (already-dirtied
   page) or `PAGE_EXECUTE_WRITECOPY` (an image RWX page before
   copy-on-write). Neither `VirtualProtectEx` nor `VirtualAllocEx` is called;
   `WriteProcessMemory` into a writable image page performs any required
   copy-on-write itself.
6. It backs up the original bytes with `ReadProcessMemory`, then writes a small
   position-independent wrapper plus the payload into the existing RWX section
   with `WriteProcessMemory`, flushes the instruction cache, and verifies the
   write by read-back. The wrapped layout is:
   - 22-byte prologue: saves `[rsp]` (the caller's return address) into a slot
     in the same RWX section, replaces `[rsp]` with the address of a completion
     trampoline, then falls through to the payload;
   - the requested shellcode, unmodified, starting at wrapper `+0x16`;
   - a 14-byte completion trampoline after the payload: `lock inc qword ptr
     [rip+counter]`, then `jmp qword ptr [rip+save_slot]`;
   - aligned 8-byte save slot and 8-byte completion counter, both inside the
     same RWX section (backed up and restored with the rest).
   The wrapper does not allocate, protect, or create anything; it only makes
   completion observable without a remote thread or target-specific event. A
   returning payload exits through the trampoline to the original caller; a
   non-returning payload (`exit_error`) terminates the target before the
   counter is set.
7. The injector waits (default `--timeout 5000`) for either the completion
   counter to become non-zero (payload executed and returned via normal
   control flow) or the target to exit. If the payload returns, the injector
   writes the original bytes back with `WriteProcessMemory` (first 8 bytes
   written last so the lab victim does not observe activation/restoration
   mid-write), flushes the instruction cache, and verifies the restored bytes
   by read-back. It then verifies payload side effects and target stability.

The wrapper writes both the leading 8 activation bytes and the rest of the
region with separate `WriteProcessMemory` calls: bytes `+8..end` are written
first, then the first 8 bytes last. The lab victim waits until the first 8
bytes differ from the original snapshot before calling the stub, and waits
until they match again before resuming/returning, so it never calls across a
torn write.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Completion counter increments, original bytes are restored and read-back verified, target stays alive, and `MutaGen-ICE` appears in captured stdout for a self-spawned victim (no programmatic stdout check for `--pid`) |
| `create_temp_file` | Completion counter increments, original bytes restored and verified, and `%TEMP%\<target pid>.txt` exists (the injector removes a stale marker file before patching so the check reflects this run) |
| `exit_error` | Target exits with code `42`; the shellcode never returns, so there is no completion counter and no restore is possible because the process is gone |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID`
for an existing target that already loads the DLL and executes the selected
stub. `exit_error` is refused with `--pid` so an existing process cannot be
terminated by mistake. For an existing target, verify with `create_temp_file`
and check `%TEMP%\<target pid>.txt`; never use `exit_error` against a real
process. A payload must return via `ret` (the wrapper redirects that return
through the completion trampoline) or terminate the process; a payload that
loops forever times out and the injector leaves the overwritten bytes in place
because the target may still be executing them.

## Build and test

```sh
make                 # builds app.exe (and embedded RWX fixture DLL) with x86_64-w64-mingw32-gcc
make test            # runs print_message, create_temp_file, exit_error via ../../exec.sh
make test-print
make test-temp
make test-exit
```

Run tests sequentially (the remote harness shares `C:\lab\in` and
`C:\lab\out`). `SHELLCODE_DIR` can be overridden if the payload `.bin` files
live elsewhere.

Technique-specific examples:

```sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--function MessageBeep --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--rwx-offset 0x2200 --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--section .autoloa --function GetForegroundWindow --payload print_message" ../../exec.sh
```

On the tested Windows 11 23H2 (build 22631) VM:

- `C:\Program Files\Git\usr\bin\msys-2.0.dll` is the available vulnerable DLL.
  Its `.autoloa` section has `RVA 0x202000`, `VirtualSize 0x38f0`,
  characteristics `0xe0000020` (R/W/X). The image loader maps the first page
  `PAGE_EXECUTE_READWRITE` and most later `.autoloa` pages
  `PAGE_EXECUTE_WRITECOPY`; both are accepted as existing writable executable
  image pages. Writing the section via `WriteProcessMemory` updates/breaks
  copy-on-write without any `VirtualProtectEx` call.
- A typical default trigger is the `GetForegroundWindow` autoload stub at
  section offset `0x2230` (`RVA 0x204230`). Other named stubs such as
  `MessageBeep` (`0x2480`) also work when the target calls that stub; the
  injector scans `.autoloa` for the name/stub pattern instead of using a
  hardcoded address, and the DLL base is resolved from the target module list.

## Preconditions

### Required target precondition (real target)

- A running, same-user x64 process that **already loads a DLL with an existing
  RWX section** (`--dll NAME|PATH`; module basename is matched
  case-insensitively). For example, any msys2/Git process that has loaded
  `msys-2.0.dll`. `--pid` never loads the DLL; if it is absent the injector
  reports the missing precondition and exits nonzero without modifying anything.
- The chosen module must have a PE section with RWX characteristics whose
  mapped pages are committed, executable and writable `MEM_IMAGE` owned by the
  module (`PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_WRITECOPY`). The injector
  parses the in-memory PE headers and validates the exact range with
  `ReadProcessMemory`/`VirtualQueryEx` before writing. A module without an RWX
  section, or a section whose mapped pages are not executable+writable image
  pages, fails cleanly.
- **Normal control flow must reach the selected trigger while it is patched.**
  With `--function NAME` (default `GetForegroundWindow`) the target must call
  that msys autoload stub during the `--timeout` window. With `--rwx-offset`
  the operator must choose an offset that the target actually executes (for
  example a hot function/code path inside the RWX section). The injector
  cannot make the target execute it: it does not create a thread, queue an
  APC, or change any protection. If the target never reaches the trigger, the
  injector times out, leaves the overwritten bytes in place (the target may
  still reach them later), and exits nonzero. The overwritten function is
  replaced by the payload until restoration; the target must tolerate the
  payload's return value/side effects on that call and must not call other
  code inside the same overwritten byte range while patched. For msys autoload
  stubs a default `GetForegroundWindow` call's return value is harmless in the
  lab victim; choose a rarely-called stub/range on a real target.
- Same-user access with `PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
  PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE`. CFG/CET or
  process policies that reject writes to image pages or block execution from
  that section will cause a clean failure before/while writing; the injector
  restores the backed-up bytes if the write/verification fails.
- The payload must be position-independent, must preserve non-volatile
  registers and return via `ret` if it is expected to return, or terminate the
  process (`exit_error`). The wrapper places the payload at wrapper `+0x16`
  and redirects its return address through the completion trampoline, so any
  relative references inside the payload remain valid.

### What the lab victim implements

`--victim-mode msys` (default for the self-spawned victim) is a test harness
that deliberately provides the precondition:

- It calls `LoadLibraryW` on `--dll` (default `msys-2.0.dll`; if no path is
  given, it also tries the common Git MSYS paths such as `C:\Program
  Files\Git\usr\bin\msys-2.0.dll`) and prints the loaded module base.
- It parses its own PE headers, selects the RWX section (`--section`, default
  first suitable RWX section, `.autoloa` for `msys-2.0.dll`) and locates the
  trigger stub by `--function` or uses `--rwx-offset`. It prints the trigger
  address/offset.
- For the default `GetForegroundWindow` signature it calls the original
  autoload stub once (a normal call into the RWX section, which also resolves
  the stub) before signaling the ready event `Local\procinj19-ready-<pid>`.
  It captures the first 8 bytes of the stub as the original snapshot.
- It polls the stub's first 8 bytes. When it sees they have changed (the
  injector patched it), it calls the stub once as a normal function call. The
  patched wrapper runs the payload and returns through the completion
  trampoline. It then waits until the first 8 bytes match the original snapshot
  again (injector restored the bytes) and idles until `--victim-wait` expires.
  It does not call the stub after restoration, avoiding a race with the
  injector's restore read-back verification.
- This loaded-DLL exercise and patch-detection call are **purely lab
  preconditions/harness behavior**. A real target must already have the
  vulnerable DLL loaded and must execute the chosen stub/offset through its
  own normal control flow; do not assume arbitrary processes satisfy this.
  `--victim` is the internal helper mode used by the injector; it requires
  `--victim-mode msys` (or default) and exits after `--victim-wait`.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns
  `app.exe --victim --victim-mode msys --dll NAME --function NAME --victim-wait
  MS` (or forwards `--section`/`--rwx-offset`), waits up to 5 seconds for the
  ready event, and verifies the module appears in the target's module list
  before injecting. Spawned victims inherit stdin/stdout/stderr so
  `print_message` output is captured.
- With `--pid PID`, the injector uses the existing process only. It verifies
  that `--dll` is already loaded, that an existing RWX section/validated range
  is present, and that the trigger stub can be resolved. If the DLL is missing,
  no RWX section is mapped, `--function` is not found, the range is not
  executable+writable `MEM_IMAGE`, or the target never reaches the trigger, it
  reports the missing precondition/state and exits nonzero. It never loads a
  DLL, allocates memory, changes page protection, or creates a thread.
- `--dll NAME|PATH` selects the target module. `--section NAME` restricts the
  section; `--function NAME` chooses an msys autoload stub by name;
  `--rwx-offset OFFSET` chooses an explicit offset inside the RWX section and
  overrides `--function`. These are parsed/validated against the target's
  in-memory PE and mapped protections.
- For an existing target, verify with `create_temp_file` and check
  `%TEMP%\<target pid>.txt`; never use `exit_error` against a real process.

## Cleanup and restoration

- Only the requested wrapper+payload bytes inside the existing RWX section are
  overwritten; no memory is allocated and no page protection is changed. The
  injector backs up every overwritten byte (including the save slot and
  completion counter) with `ReadProcessMemory` before writing anything.
- When the completion counter increments (payload returned), the injector
  writes the original bytes back with `WriteProcessMemory` (split so the first
  8 bytes are restored last), flushes the instruction cache, and verifies the
  full restored range by read-back. It then verifies payload side effects and
  checks the target remains alive and stable for a settle period.
- On any failure after patching while the target is alive and the payload is
  not known to be executing (for example a failed read-back/write), cleanup
  attempts the same restore. On timeout the injector leaves the overwritten
  bytes in place and reports their address/size, because the target may still
  reach or be executing the overwritten code; it never overwrites live code.
  `exit_error` terminates the target before restoration, so restoration is not
  possible. Spawned victims are terminated during cleanup unless
  `--keep-victim` is set.

## Detection artifacts

- Writing into an image-backed RWX section changes the bytes from the on-disk
  DLL image. Because `.autoloa` is already writable/COW, the write updates or
  breaks copy-on-write on the affected pages; whether the page was already
  `PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_WRITECOPY`, the section is still a
  modified executable image page while patched. After restoration the bytes
  match the original again, but copy-on-write/working-set page accounting may
  retain dirty/private image-page artifacts (as with any image write).
- No new private executable allocation, no `VirtualProtectEx` RWX transition,
  no remote thread/APC event is created; the targeted surface is the
  `WriteProcessMemory` into an existing `MEM_IMAGE` RWX section and normal
  thread execution inside that legitimate module's RWX section. Tools that
  flag cross-process writes into executable module sections, or DLLs with RWX
  sections, can observe the patched bytes and the writing operation. A
  `CreateRemoteThread`-only heuristic sees no new thread; execution proceeds
  on an existing target thread's normal call path.
- The payload runs from a DLL-backed address rather than private memory, but
  the section is an authentic RWX section of the loaded DLL; the overwrite is
  detectable as a disk-vs-memory section mismatch while active. The completion
  wrapper adds a small return-oriented prologue/trampoline and counter in the
  same section (also restored afterward).

## Options

```
--pid PID            target an existing process that already loads the DLL and triggers the stub
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for normal-flow trigger completion (default 5000)
--dll NAME|PATH      loaded DLL with an existing RWX section (default msys-2.0.dll)
--section NAME       optional RWX PE section name (default first suitable RWX section)
--function NAME      msys autoload stub to overwrite/trigger (default GetForegroundWindow)
--rwx-offset OFFSET  explicit offset inside the RWX section (overrides --function)
--victim-mode msys   victim mode for --victim/spawned victim (msys)
--fixture-dll        use the embedded RWX-section fixture DLL when msys is absent/present
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: load --dll and exercise the trigger stub
```

Diagnostics go to stdout with `[*]`, `[+]`, `[-]` prefixes showing the target
PID, host DLL path/base, RWX section RVA/VirtualSize/characteristics, selected
trigger offset/address and source (`--function`, `--rwx-offset`, or msys
autoload stub), completion counter/trampoline addresses, backup/write/read-back
status, whether the normal-flow trigger completed and returned, payload
verification, restoration read-back, cleanup, and target stability. `--help`
also documents the required real-target precondition, the lab victim behavior,
and the refusal of `exit_error` with `--pid`.
