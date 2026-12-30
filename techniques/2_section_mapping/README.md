# 2. Section mapping injection

`OpenProcess` -> `NtCreateSection(SEC_COMMIT, PAGE_EXECUTE_READWRITE)` ->
local `NtMapViewOfSection` (RW) -> remote `NtMapViewOfSection` (RX) ->
`memcpy` into local view -> `CreateRemoteThread` at the remote view.

The shellcode is copied into the injector's writable view of a kernel-backed
section object; the target's read/execute view of the same section mirrors the
bytes, so no `WriteProcessMemory` or remote `VirtualAllocEx` is used. The view
is unmapped in both processes and the section handle is closed during cleanup.

By default the injector spawns its own benign victim process (`app.exe --victim`),
injects into it by PID, and waits for the remote thread. Output handles are
inherited by the victim so the test shellcodes in
`~/repos/Mutagen-ICE/data/shellcodes` can be observed end to end:

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists |
| `exit_error` | victim exits with code `42` |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single executable.
Use `--shellcode FILE` to inject an arbitrary raw shellcode file, and
`--pid PID` to target an already-running process.

## Build

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
```

`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Test with exec.sh (remote Windows VM)

```sh
make test            # runs all three embedded payloads via ../../exec.sh
make test-print      # or individually
make test-temp
make test-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload print_message --rwx" ../../exec.sh
```

## Options

```
--pid PID            inject into existing process (default: spawn --victim)
--payload NAME       print_message | create_temp_file | exit_error
--shellcode FILE     raw shellcode file instead of embedded payload
--victim-wait MS     victim lifetime (default 20000)
--timeout MS         remote-thread wait (default 5000)
--rwx                map the remote view PAGE_EXECUTE_READWRITE instead of RX
--keep-victim        leave the spawned victim running
```

Writes a short diagnostic trace (PID, section handle, local/remote view
addresses, bytes copied, remote TID, thread exit code, verification result) to
stdout.

## Preconditions: lab victim vs real target

1. **Required target precondition (real target).** A running, same-user process
   that the injector can open with `PROCESS_CREATE_THREAD |
   PROCESS_VM_OPERATION` (plus `PROCESS_QUERY_INFORMATION`/`SYNCHRONIZE` for
   waiting and `PROCESS_VM_READ` for the access check). No special thread
   state, alertable wait, GUI window/message pump, loaded module/section,
   fiber/thread-pool/COM state, or Windows-build-specific offset is required:
   the injector creates the section and maps the executable view into the
   target itself. `NtMapViewOfSection` requires the target's
   `PROCESS_VM_OPERATION` right; `CreateRemoteThread` requires
   `PROCESS_CREATE_THREAD`.
2. **What the lab victim implements.** None specific to this technique. The
   self-spawned victim (`app.exe --victim --victim-wait MS`) only sleeps and
   exists as a benign harness so the embedded test payloads can be observed.
   It creates no thread, window, module, or other precondition for the
   injection; a real target must already be running and satisfy the access
   rights above.
3. **Real-target selection and validation.** Use `--pid PID` to select an
   existing process instead of the spawned victim. The injector validates the
   precondition by calling `OpenProcess` with the required access mask and
   reports `OpenProcess: success (target precondition access rights granted)`
   or fails cleanly with `OpenProcess(...) failed (error ...): target
   precondition not met` before creating any section/thread. It does not
   assume arbitrary processes satisfy the precondition.
4. **Cleanup and restoration.** After the remote thread finishes, the remote
   RX/RWX view and the local RW view are unmapped with
   `NtUnmapViewOfSection`, and the thread, section, and process handles are
   closed (the remote unmap is skipped if the target already exited, e.g. for
   `exit_error`). The technique does not patch target code/data or modify
   thread contexts, so no target bytes or context need restoring. Spawned
   victims are terminated unless `--keep-victim` is passed.

The `--help` output and runtime diagnostics repeat these preconditions, the
lab-victim note, real-target validation, and cleanup behavior.

## Notes / limitations

- Requires `PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD` (plus query/synchronize
  for waiting) on the target; `NtMapViewOfSection` maps the section directly
  into the target process.
- The local view is mapped `PAGE_READWRITE` and the remote view
  `PAGE_EXECUTE_READ`; a `PAGE_EXECUTE_READWRITE` section is created so both
  mappings are permitted. Use `--rwx` for shellcode with self-modifying stubs.
- The remote view is unmapped after the remote thread finishes (unless the
  target exited, e.g. with `exit_error`).
