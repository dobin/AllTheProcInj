# 1. Classic remote-thread shellcode injection

`OpenProcess` -> `VirtualAllocEx` -> `WriteProcessMemory` -> `VirtualProtectEx` (RW -> RX) -> `CreateRemoteThread`.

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

## Preconditions

- The lab victim only sleeps; it creates no special target state.
- A real target must be a running same-user process with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` (plus query
  / synchronize rights) and must tolerate an extra remote thread.
- Use `--pid PID` to target a real process. `print_message` output is only
  visible for a self-spawned victim whose stdout is inherited; use
  `create_temp_file` for other targets.

## Options

```
--pid PID            inject into existing process (default: spawn --victim)
--payload NAME       print_message | create_temp_file | exit_error
--shellcode FILE     raw shellcode file instead of embedded payload
--victim-wait MS     victim lifetime (default 20000)
--timeout MS         remote-thread wait (default 5000)
--rwx                allocate PAGE_EXECUTE_READWRITE instead of RW -> RX
--keep-victim        leave the spawned victim running
```

Writes a short diagnostic trace (PID, allocated address, bytes written, remote
TID, thread exit code, verification result) to stdout.
