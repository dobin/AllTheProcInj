# 17. Module overloading / DLL hollowing (shellcode payload)

`OpenProcess` -> open a legitimate DLL on disk -> `NtCreateSection(SEC_IMAGE,
PAGE_READONLY)` -> remote `NtMapViewOfSection` -> parse the DLL's PE headers ->
`NtProtectVirtualMemory` -> `NtWriteVirtualMemory` shellcode into the mapped
`.text` -> restore protection -> `NtCreateThreadEx` (fallback
`CreateRemoteThread`) at the image-backed shellcode -> wait -> remote
`NtUnmapViewOfSection`.

The injector maps an image section of an on-disk DLL (default
`%SystemRoot%\System32\version.dll`) directly into the target process. The
mapped view is a `MEM_IMAGE` mapping whose pages are backed by the legitimate
DLL file and whose initial protections come from the DLL's PE sections. No
`LoadLibrary` runs in the target, no `DllMain` is invoked, and no PEB loader
list entry is created.

The injector parses the on-disk PE to locate the executable `.text` section,
temporarily changes only the shellcode range to `PAGE_READWRITE` (never RWX),
writes the payload with `NtWriteVirtualMemory`, restores the original
protection (`PAGE_EXECUTE_READ` on the tested DLL), flushes the instruction
cache, and verifies the bytes by read-back. It then starts a remote thread at
that address, waits for it, and unmaps the entire image view with
`NtUnmapViewOfSection` so the mapping and any copy-on-write private pages are
released. The DLL file on disk is never modified, and no suspended process is
created (`CREATE_SUSPENDED` is not used).

The related "DLL hollowing" variant that loads a DLL normally and overwrites
its entry point is not needed here: module overloading maps the sacrificial
DLL image itself into a running user-chosen target.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Remote thread completes, view is unmapped, target stays alive, and `MutaGen-ICE` appears in captured stdout for a self-spawned victim (no programmatic stdout check for `--pid`) |
| `create_temp_file` | Remote thread completes, view is unmapped, target stays alive, and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Target exits with code `42`; the process is gone before the view can be unmapped |

Use `--shellcode FILE` for arbitrary returning raw shellcode and `--pid PID` to
target an existing process. `exit_error` is refused with `--pid` so an
existing process cannot be terminated by mistake. For an existing target use
`create_temp_file` and check `%TEMP%\<target pid>.txt`.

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

Technique-specific example:

```sh
BUILD=$PWD/app.exe ARGS="--dll version.dll --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--dll C:\\Windows\\System32\\winhttp.dll --payload create_temp_file" ../../exec.sh
```

## Preconditions

### Required target precondition (real target)

- A running, same-user x64 process that can be opened with
  `PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
  PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE`.
- No special target thread state (alertable/suspended/waiting), GUI message
  pump, loaded module, fiber/FLS, thread pool, or COM activity is required. The
  injector creates the section from the injector side and maps the image view
  into the running target itself; the sacrificial DLL does not need to be
  loaded in the target already.
- The chosen on-disk DLL (`--dll NAME|PATH`, default `version.dll` resolved in
  System32) must be a readable x64 PE image with an executable `.text` (or
  another executable) section large enough for the payload. On the tested
  Windows 11 23H2 build 22631, `version.dll` `.text` is large enough for all
  embedded payloads (largest is 601 bytes). A larger custom payload can use a
  larger DLL such as `winhttp.dll`, or `--shellcode` with a small payload.
- The target must allow `NtMapViewOfSection`, `NtProtectVirtualMemory`,
  `NtWriteVirtualMemory`, and remote thread creation; CFG/CET or other
  process policies that block image protection changes/remote threads will
  cause a clean failure. The injector validates the mapped view is
  `MEM_IMAGE`, contains the expected PE headers, and that the shellcode range
  is committed usable image memory before overwriting.

### What the lab victim implements

None specific to this technique. The self-spawned victim
(`app.exe --victim --victim-wait MS`) is a plain sleeping harness whose stdout
/ stderr handles are inherited so the embedded payloads can be observed. It
loads no special DLL and creates no special thread/window/pool precondition:
the injector maps the DLL image into it just as it would into a real target.
`--victim` is an internal mode used by the spawner.

### Real-target selection and failure behavior

- Without `--pid`, the injector spawns its own victim and injects into it by
  PID. With `--pid PID`, it uses the existing process only.
- `--dll NAME|PATH` selects the legitimate DLL image to map. A bare name is
  resolved under `%SystemRoot%\System32`; a path is used as given. The DLL is
  opened from disk by the injector, never loaded into the injector or target.
- The injector validates the precondition at runtime: `OpenProcess` must grant
  the required rights; the file must open and parse as an x64 PE whose
  executable section fits the payload; `NtCreateSection(SEC_IMAGE)` and remote
  `NtMapViewOfSection` must succeed; the remote view must have valid matching
  PE headers, be `MEM_IMAGE`, and contain the shellcode range. Missing file,
  access denied, invalid PE, payload too large, or mapping failure all exit
  nonzero without modifying target state.
- For an existing target, verify with `create_temp_file` and check
  `%TEMP%\<target pid>.txt`; never use `exit_error` against a real process.

## Cleanup and restoration

- The target's own code and loaded modules are never modified. The only
  target-visible modification is the fresh `MEM_IMAGE` view mapped by the
  injector, whose `.text` range is changed to `PAGE_READWRITE`, written with
  shellcode, and restored to its original protection before execution.
- After the remote thread finishes, the injector unmaps the entire remote view
  with `NtUnmapViewOfSection` while the target is still alive, which removes
  the mapped image and its copy-on-write pages. Then it closes the thread,
  section, file, and process handles and checks the target remains stable.
- On an error before thread creation, cleanup restores the protection if
  needed and unmaps the view. If the thread times out while the target is still
  alive and may still be executing the shellcode, the view is deliberately left
  mapped and the injector reports this state rather than unmapping live code.
- For `exit_error` the target terminates before the unmap/cleanup of the view
  is possible; the OS tears down the process and its mappings. Spawned victims
  are terminated during cleanup unless `--keep-victim` is passed.

## Detection artifacts

- The mapped DLL is not present in the target's PEB loader list (no
  `LdrpLoadDll`/`DllMain`), yet the target has an extra `MEM_IMAGE` view backed
  by a DLL file. Tools comparing PEB module lists against virtual memory
  mappings or section objects can flag this missing-loader-entry mismatch.
- While the view exists, the mapped `.text` page differs from the on-disk DLL
  and has copy-on-write private/dirty pages; post-unmap the view is gone. The
  `NtProtectVirtualMemory` RW/RX transition, `NtWriteVirtualMemory` to an
  image mapping, `NtMapViewOfSection` of a `SEC_IMAGE` section into another
  process, and the remote thread start inside that image-backed view are
  visible to runtime kernel/ETW/EDR telemetry.
- The remote thread start address lies in `MEM_IMAGE` and looks module-backed
  to heuristics that only flag private executable allocations, but the view is
  absent from normal module enumeration and the thread appears in an unlisted
  module image.

## Options

```
--pid PID            target an existing process (default: spawn --victim)
--payload NAME       print_message (default) | create_temp_file | exit_error
--shellcode FILE     raw returning shellcode file instead of embedded payload
--victim-wait MS     victim lifetime for self-spawned victim (default 20000)
--timeout MS         wait for the remote thread (default 5000)
--dll NAME|PATH      legitimate DLL image to map (default version.dll from System32)
--keep-victim        leave a spawned victim running after the test
--victim             internal helper: sleep for --victim-wait and exit
```

Diagnostics go to stdout with `[*]`, `[+]`, `[-]` prefixes showing the target
PID, DLL path and PE section layout, section/view handles and addresses,
mapped memory type/protection, write/read-back status, remote TID, payload
verification, view unmap, cleanup, and target stability.
