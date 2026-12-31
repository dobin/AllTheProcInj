# 15. Module stomping

This technique executes shellcode from the executable `.text` section of a
legitimate DLL already loaded in the target process, instead of allocating new
private executable memory. The shellcode bytes live in image-backed `MEM_IMAGE`
pages that already belong to the host module.

1. The injector resolves the chosen host DLL (`--dll`, default `version.dll`)
   in the target via a Toolhelp module snapshot. If the target was self-spawned,
   it waits for the lab victim to load the DLL. With `--pid`, the DLL must
   already be loaded.
2. It opens the target with `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
   PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
   SYNCHRONIZE`, reads the target's in-memory PE headers, and locates the
   executable `.text` section, its `VirtualSize`, and the end of its mapped
   page range (before the next section).
3. By default it selects the trailing alignment slack of `.text` (from
   `.text VirtualSize` up to the next section/alignment boundary) as the code
   cave, so no live code bytes are overwritten. `--text-offset OFFSET` can
   select another offset relative to `.text` start when the operator has
   identified a safe region. The selected range must be committed, executable,
   `MEM_IMAGE` memory owned by the host module.
4. It reads and backs up the original bytes, changes the page to
   `PAGE_EXECUTE_READWRITE` with `VirtualProtectEx`, writes the shellcode with
   `WriteProcessMemory`, restores the original protection (normally
   `PAGE_EXECUTE_READ`), and verifies the write by reading it back.
5. It calls `CreateRemoteThread` with the thread start address inside the host
   DLL's `.text` page. The thread start address therefore resolves into a
   legitimate module mapping rather than a private executable allocation.
6. After the remote thread returns (or the target exits for `exit_error`), the
   injector restores the original bytes, restores the original page protection,
   and verifies the restored bytes by reading them back before checking target
   stability.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Remote thread completes and `MutaGen-ICE` appears in captured stdout for a self-spawned victim (no programmatic stdout check for `--pid`) |
| `create_temp_file` | Remote thread completes and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Target exits with code `42`; `.text` restoration is impossible because the target is gone |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` for
an existing target that already has the chosen host DLL loaded. `exit_error` is
refused with `--pid` so an existing process cannot be terminated by mistake.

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

Technique-specific tests:

```sh
BUILD=$PWD/app.exe ARGS="--dll winhttp.dll --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--dll version.dll --text-offset 0x2000 --payload create_temp_file" ../../exec.sh
```

## Preconditions

### Required target precondition (real target)

- x64 Windows running process that already has the selected host DLL loaded
  (`--dll NAME`; the module basename is matched case-insensitively). On the
  tested Windows 11 23H2 (build 22631), `version.dll` `.text` has
  `VirtualSize = 0x2a50`, mapped through `0x4000`, leaving `0x5b0` (1456) bytes
  of trailing alignment slack. The largest embedded payload is 601 bytes, so
  `version.dll` is enough for the built-in payloads; larger custom shellcode
  can use a DLL with more slack (for example `winhttp.dll` with `0xa89` bytes or
  `rpcrt4.dll` with `0xff5` bytes on the tested build) or `--text-offset`.
- The selected `.text` range must be committed, executable `MEM_IMAGE` memory
  whose `AllocationBase` is the host module, and must have at least the payload
  size of room. The injector parses the target's PE headers at runtime and
  validates all of this; if the DLL is absent, has no suitable room, or the
  range is not executable image memory, it fails before modifying anything.
- The host DLL must not run the overwritten bytes concurrently. By default the
  cave is trailing alignment padding beyond `.text VirtualSize`, not live code.
  When `--text-offset` selects bytes inside the declared `.text` content, the
  operator is responsible for choosing a rarely-used/safe region and the
  restore happens as soon as the remote thread finishes. In particular, do not
  overwrite the DLL entry point/DllMain (for example `.text` offset 0): creating
  a remote thread sends `DLL_THREAD_ATTACH` to loaded DLLs, so a stomped
  DllMain can crash the target. On the tested `version.dll`, offset `0x2000`
  works while offset 0 crashes during thread-attach processing.
- Same-user access with `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
  PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
  SYNCHRONIZE`. Unlike the pointer/callback techniques, this implementation
  uses `CreateRemoteThread` to execute from the module-backed page. A target
  with CFG/CET policy or page protections that block `VirtualProtectEx` on
  image `.text` pages may reject the patch; the injector reports the failure
  and restores what it changed.
- A payload that returns lets the injector restore `.text` after the remote
  thread terminates. A payload that never returns times out; the injector
  intentionally leaves the stomped bytes in place because the thread may still
  be executing them, and reports this state. `exit_error` terminates the target
  before restoration, so restoration is not possible.

### What the lab victim implements

`--victim-mode dll` (default for the self-spawned victim) calls
`LoadLibraryW` on the `--dll` name (default `version.dll`), prints the loaded
module base, and sleeps for `--victim-wait` ms. It does not call any function
in the host DLL, so overwriting its `.text` does not disturb the victim's
sleep loop. This loaded DLL is **purely a test precondition**; a real target
must already have a suitable host DLL loaded, and `--pid` never loads a DLL
into the target.

`--victim` is the internal victim mode used by the injector; it requires
`--victim-mode dll` (or default) and exits after `--victim-wait`.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns
  `app.exe --victim --victim-mode dll --dll NAME --victim-wait MS`, waits up to
  3 seconds for the module to appear in the target's module list, then injects
  into it.
- With `--pid PID`, it uses the existing process only. It verifies that the host
  DLL is already loaded and that its mapped `.text` has sufficient room. If
  not, it reports the missing precondition and exits nonzero without patching.
- `--dll NAME` chooses the host DLL; `--text-offset OFFSET` optionally chooses a
  cave offset relative to `.text` (decimal or `0x` hex). Both are validated
  against the target's `.text` bounds and memory protection.
- For an existing target, verify with `create_temp_file` and check
  `%TEMP%\<target pid>.txt`; never use `exit_error` against a real process.

## Cleanup and restoration

- Original `.text` bytes are backed up before any modification. The injector
  writes only the requested shellcode length, restores the original page
  protection before starting the remote thread, and verifies the stomped bytes
  by read-back.
- After the remote thread terminates, the injector changes the page protection
  as needed, writes the backup bytes back, restores the original protection,
  and verifies the restored bytes by read-back. It then verifies the payload
  side effect and checks the target remains alive.
- On any failure after patching but before/after thread creation while the
  thread is not running, cleanup restores the original bytes and protection.
  If the thread times out and may still be executing, bytes are left in place
  and reported rather than overwriting live code. Spawned victims are
  terminated during cleanup unless `--keep-victim` is set; an `exit_error`
  victim has already exited with code `42` and cannot be restored.

## Detection artifacts

- While stomped, the `.text` page's in-memory bytes differ from the DLL on disk
  (disk-vs-memory / section-integrity mismatch, e.g. PE-sieve/Moneta style
  checks). Even when using the trailing alignment slack, the cave lies within
  the `.text` section's raw bytes/page range; `--text-offset` inside the
  declared section content makes the mismatch even more direct.
- Writing to an image-backed `.text` page triggers copy-on-write and leaves the
  page private/dirty (`SharedOriginal`-style working-set artifacts) even after
  the original bytes and protection are restored.
- `VirtualProtectEx` protection changes, `WriteProcessMemory` into a module
  image, and `CreateRemoteThread` remain visible to kernel/ETW/EDR telemetry.
  The thread start address looks module-backed, which defeats heuristics that
  only flag threads starting in private executable memory, but not behavioral
  detection of the write/thread creation itself.

## Options

```
--pid PID            target an existing process that already has the host DLL loaded
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for the remote thread (default 5000)
--dll NAME           host DLL to load (victim) / stomp (injector), default version.dll
--text-offset OFFSET optional cave offset relative to .text start (decimal or 0x hex)
--victim-mode dll    victim mode for --victim/spawned victim (dll)
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: load --dll and sleep for --victim-wait
```
