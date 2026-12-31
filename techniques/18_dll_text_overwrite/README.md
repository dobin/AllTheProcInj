# 18. DLL `.text` overwrite (image-backed code cave)

This technique overwrites shellcode inside the executable `.text` section of an
already-loaded DLL in a running target process, then starts a remote thread at
that image-backed (`MEM_IMAGE`) address instead of allocating private executable
memory. The overwritten bytes are backed up and restored, and the original page
protection is put back, after the payload has executed.

1. The injector resolves the chosen host DLL (`--dll`, default `version.dll`)
   in the target via a Toolhelp module snapshot. For a self-spawned victim it
   waits for the lab victim to load the DLL and signal readiness. With `--pid`,
   the DLL must already be loaded.
2. It opens the target with `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
   PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
   SYNCHRONIZE`, reads the target's in-memory PE headers, and locates the
   executable `.text` section, its `VirtualSize`, the mapped end before the next
   section, and the PE entry point RVA.
3. It scans `.text` for a safe code cave for the payload:
   - first, trailing alignment slack after `.text VirtualSize` (preferred);
   - otherwise, the longest interior run of `0xCC` (`INT3`) padding bytes that
     fits the payload and does not overlap the PE entry point/DllMain;
   - otherwise, the longest interior run of `0x00` padding bytes under the same
     conditions.
   `--text-offset OFFSET` can instead select an operator-chosen offset relative
   to `.text`; it is refused if the range overlaps the PE entry point and warns
   when it selects declared code. The selected range must be committed,
   executable `MEM_IMAGE` memory owned by the host module, and is validated with
   `VirtualQueryEx` before any write.
4. It reads and backs up the original bytes, changes the page to
   `PAGE_READWRITE` with `VirtualProtectEx` (never `PAGE_EXECUTE_READWRITE`),
   writes the shellcode with `WriteProcessMemory`, restores the original
   protection (normally `PAGE_EXECUTE_READ`), flushes the instruction cache, and
   verifies the write by read-back.
5. It calls `CreateRemoteThread` with the thread start address inside the host
   DLL's `.text` page. It then queries the new thread's Win32 start address via
   `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` and verifies that
   it matches the cave address inside the module's executable `MEM_IMAGE`
   mapping.
6. After the remote thread returns (or the target exits for `exit_error`), the
   injector makes the page writable again, writes the backed-up bytes back,
   restores the original protection, flushes the instruction cache, and verifies
   the restored bytes by read-back before checking target stability.

This differs from technique 15 in that it automatically scans `.text` for an
image-backed code cave (including interior padding runs), uses RW rather than
RWX for the transient write, verifies the remote thread start address, and
restores the original bytes and protection after execution. Compared with
technique 16, it adds the code-cave scan, entry-point exclusion, and the
thread-start verification.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Remote thread completes, start address verified in `MEM_IMAGE`, original bytes restored, and `MutaGen-ICE` appears in captured stdout for a self-spawned victim (no programmatic stdout check for `--pid`) |
| `create_temp_file` | Remote thread completes, start address verified, original bytes restored, and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Target exits with code `42`; restoration is impossible because the process is gone |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` for
an existing target that already has the chosen host DLL loaded. `exit_error` is
refused with `--pid` so an existing process cannot be terminated by mistake.
Because the host bytes are restored after execution, the payload should not
depend on code or data remaining at the overwritten region after it returns.

## Build and test

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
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
BUILD=$PWD/app.exe ARGS="--dll winhttp.dll --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--dll version.dll --text-offset 0x2000 --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--dll msvcp_win.dll --text-offset 0x2000 --payload create_temp_file" ../../exec.sh
```

On the tested Windows 11 23H2 (build 22631) VM:

- `version.dll` `.text`: `VirtualSize = 0x2a50`, mapped to `0x4000`, trailing
  slack `0x5b0` bytes; auto selection succeeds for all embedded payloads.
- `winhttp.dll` `.text`: trailing slack `0xa89` bytes; auto selection succeeds.
- `msvcp_win.dll` `.text`: trailing slack only `0x17e` bytes, so the 397/601-byte
  embedded payloads fail the automatic cave check cleanly; using
  `--text-offset 0x2000` works on the tested build. This is a useful rarely-used
  host DLL example when the operator has verified a safe offset.

## Preconditions

### Required target precondition (real target)

- x64 Windows running process that already has the selected host DLL loaded
  (`--dll NAME`; module basename matched case-insensitively). A real target must
  provide this itself; `--pid` never loads a DLL into the target.
- The loaded DLL must have a safe, protectable `.text` patch region large enough
  for the payload: trailing alignment slack, an interior padding code cave, or a
  verified `--text-offset` region. On the tested build, `version.dll` has
  `0x5b0` bytes of trailing slack (largest embedded payload is 601 bytes), and
  `winhttp.dll` has `0xa89` bytes. The injector parses the target's in-memory PE
  headers, validates the range is committed executable `MEM_IMAGE` memory owned
  by the host module, and avoids the PE entry point for automatic selection and
  explicit offsets. If the DLL is absent, has no suitable cave, or the range is
  not executable image memory, it fails before modifying anything.
- The host DLL must not execute the overwritten bytes while patched. Automatic
  selection prefers trailing alignment padding and interior padding runs rather
  than active code. When `--text-offset` selects declared `.text` content, the
  operator is responsible for choosing a rarely-used/safe region; avoid DllMain
  and active code paths because creating a remote thread sends
  `DLL_THREAD_ATTACH` to loaded DLLs. Prefer a rarely-used host DLL such as
  `msvcp_win.dll` (with a verified safe offset) where appropriate.
- Same-user access with `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
  PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
  SYNCHRONIZE`. A target with CFG/CET policy or page protections that block
  `VirtualProtectEx` on image `.text` pages may reject the patch; the injector
  reports the failure and restores what it changed. The cave must not sit on a
  CFG-protected/active indirect-call path while patched.
- A returning payload lets the injector restore `.text` after execution. A
  payload that never returns times out; the injector intentionally leaves the
  overwritten bytes in place because the thread may still be executing them, and
  reports this state. `exit_error` terminates the target before restoration, so
  restoration is not possible.

### What the lab victim implements

`--victim-mode dll` (default for the self-spawned victim) calls `LoadLibraryW`
on the `--dll` name (default `version.dll`), prints the loaded module base,
signals a per-PID ready event (`Local\procinj18-ready-<pid>`), and sleeps for
`--victim-wait` ms in 50 ms slices. It does not call any function in the host
DLL, so overwriting its `.text` does not disturb the victim's sleep loop. This
loaded DLL is **purely a test precondition**; a real target must already have a
suitable host DLL loaded.

`--victim` is the internal victim mode used by the injector; it requires
`--victim-mode dll` (or default) and exits after `--victim-wait`.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns
  `app.exe --victim --victim-mode dll --dll NAME --victim-wait MS`, waits up to
  3 seconds for the ready event and for the module to appear in the target's
  module list, then injects into it.
- With `--pid PID`, it uses the existing process only. It verifies that the host
  DLL is already loaded and that its mapped `.text` has a safe cave of the
  required size. If not, it reports the missing precondition and exits nonzero
  without patching.
- `--dll NAME` chooses the host DLL; `--text-offset OFFSET` optionally chooses a
  patch offset relative to `.text` start (decimal or `0x` hex). Both are
  validated against the target's `.text` bounds, entry point, and memory
  protection.
- For an existing target, verify with `create_temp_file` and check
  `%TEMP%\<target pid>.txt`; never use `exit_error` against a real process.

## Cleanup and restoration

- Original `.text` bytes are backed up before any modification. The injector
  writes only the requested shellcode length, uses RW (never RWX) while writing,
  restores the original page protection before starting the remote thread, and
  verifies the overwritten bytes by read-back.
- After the remote thread terminates, the injector changes the page protection
  to RW, writes the backup bytes back, restores the original protection, flushes
  the instruction cache, and verifies the restored bytes by read-back. It then
  verifies the payload side effect and checks the target remains alive.
- On any failure after patching but before/after thread creation while the
  thread is not running, cleanup restores the original bytes and protection. If
  the thread times out and may still be executing, bytes are left in place and
  reported rather than overwriting live code. Spawned victims are terminated
  during cleanup unless `--keep-victim` is set; an `exit_error` victim has
  already exited with code `42` and cannot be restored.

## Detection artifacts

- While overwritten, the `.text` page's in-memory bytes differ from the DLL on
  disk (disk-vs-memory / section-integrity mismatch, e.g. PE-sieve/Moneta style
  checks). This includes padding caves inside the `.text` range; an explicit
  `--text-offset` inside declared code makes the mismatch more direct. After the
  restore completes, the bytes and protection match the original image again, so
  a post-facto scan sees no modified code in the host module.
- Writing to an image-backed `.text` page triggers copy-on-write and leaves the
  page private/dirty (`SharedOriginal`-style working-set artifacts) even after
  the original bytes and protection are restored. The restore does not undo
  kernel memory-manager accounting.
- `VirtualProtectEx` protection changes (RW then original), `WriteProcessMemory`
  into a module image, and `CreateRemoteThread` remain visible to runtime
  kernel/ETW/EDR telemetry. The thread start address looks module-backed and is
  verified inside `MEM_IMAGE`, which defeats heuristics that only flag threads
  starting in private executable memory, but not behavioral detection while the
  payload executes.

## Options

```
--pid PID            target an existing process that already has the host DLL loaded
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for the remote thread (default 5000)
--dll NAME           host DLL to load (victim) / overwrite (injector), default version.dll
--text-offset OFFSET optional patch offset relative to .text start (decimal or 0x hex)
--victim-mode dll    victim mode for --victim/spawned victim (dll)
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: load --dll and sleep for --victim-wait
```

Diagnostics go to stdout with `[*]`, `[+]`, `[-]` prefixes showing the target
PID, host DLL path/base, `.text` layout and entry point, selected cave and why it
was chosen, backed-up byte count, write/read-back status, remote TID and
verified start address inside `MEM_IMAGE`, payload verification, restored
bytes/protection, cleanup, and target stability.
