# 8. Threadless injection (ntdll prologue patch -> trampoline -> shellcode)

`OpenProcess` -> module snapshot for target `ntdll.dll` -> resolve
`ntdll!<function>` via local export offset -> `ReadProcessMemory` prologue ->
decode complete instructions until >= 14 bytes -> `VirtualAllocEx` staging
(trampoline + shellcode RX, marker/guard RW) -> `VirtualProtectEx` +
`WriteProcessMemory` 14-byte absolute indirect jump to the trampoline ->
target calls the patched function naturally -> trampoline saves flags/volatile
argument registers, guards against re-entry, calls the shellcode on the calling
thread, writes a completion marker, restores registers/flags, executes the
stolen original instructions and jumps back to `function + stolen_len` ->
injector restores the original prologue bytes/protection and frees the staged
buffers.

No `CreateRemoteThread`, `NtCreateThreadEx`, `RtlCreateUserThread`, or APC is
used. The payload runs on whichever existing target thread makes a normal call
to the patched `ntdll` export. Default target function:
`ntdll!NtDelayExecution` (called by `Sleep`/`SleepEx`).

## Mechanism

1. **Target function resolution.** The injector enumerates target modules with
   `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)` / `Module32FirstW/NextW` to find
   the remote `ntdll.dll` base, then resolves the local
   `GetProcAddress(ntdll, function)` offset and computes
   `remote_function = remote_ntdll_base + local_export_offset`. `--function
   NAME` selects another `ntdll` export.
2. **Prologue backup and instruction-boundary decoding.** A minimal x86-64
   length decoder walks the target function's prologue instruction by
   instruction until the stolen span covers at least 14 bytes (the size of an
   absolute indirect `jmp qword ptr [rip+0]`). Every decoded instruction is
   printed with offset/length/bytes. If an instruction is RIP-relative, a
   branch/call/ret/syscall/`int`/`ud2`, or unknown to the decoder, the injector
   aborts **before** patching. On the lab Windows 11 build,
   `ntdll!NtDelayExecution` decodes as:
   ```
   +0x00 len=3  4c 8b d1                 mov r10, rcx
   +0x03 len=5  b8 34 00 00 00           mov eax, 0x34
   +0x08 len=8  f6 04 25 08 03 fe 7f 01  test byte ptr [7ffe0308h], 1
   ```
   giving a 16-byte stolen span, so the 14-byte jump is padded with two NOPs.
3. **Remote staging.** Two `VirtualAllocEx` regions are created:
   - executable buffer (`RW -> RX`) holding the trampoline and shellcode,
   - writable data buffer (`RW`) holding a 32-bit completion marker and 32-bit
     re-entry guard.

   The trampoline has the following layout:
   ```
   pushfq; push rax/rcx/rdx/r8/r9/r10/r11; sub rsp, 8
   mov rax, guard_addr; cmp dword ptr [rax], 0; jne skip_payload
   mov dword ptr [rax], 1                 ; re-entry guard
   mov rax, shell_addr; call rax          ; shellcode runs on caller's stack
   mov rcx, marker_addr; mov dword ptr [rcx], 0x444e4854 ("THND")
   mov rax, guard_addr; mov dword ptr [rax], 0
   skip_payload:
   add rsp, 8; pop r11..rax; popfq
   <stolen original prologue bytes>
   jmp qword ptr [rip+0]; dq function + stolen_len
   ```
   Saving/restoring the volatile argument registers and flags lets the
   original `NtDelayExecution` syscall stub run with its original arguments
   after the shellcode returns. The re-entry guard prevents recursive calls
   made from inside the shellcode from re-entering the payload (a guarded
   re-entry executes the stolen bytes and returns to the original function).
4. **Patch installation and restoration.** The function page is changed to
   `PAGE_EXECUTE_READWRITE` with `VirtualProtectEx`, the 14-byte absolute
   indirect jump + NOP padding is written with `WriteProcessMemory`, and the
   original page protection is restored. After the completion marker is
   observed (plus a 15 ms settle delay), the injector changes protection again,
   writes the backed-up original prologue bytes, restores the original
   protection, reads the bytes back to verify, and frees the staged buffers.

## Payload verification

By default the injector spawns its own benign victim process, injects into it
by PID, and waits for the payload side effect. Handles are inherited so test
shellcode output appears in captured stdout.

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout; completion marker confirms the trampoline ran |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists after marker/restore |
| `exit_error` | victim exits with code `42` (self-spawned victims only; refused for `--pid`) |
| `--shellcode FILE` | completion marker observed after the shellcode returns; target stays running |

The three `.bin` files are embedded at build time via the generated
`embedded_shellcodes.h`, because `exec.sh` uploads only the single executable.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Same-user running x64 process with access rights `PROCESS_VM_OPERATION |
     PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION |
     SYNCHRONIZE`. `PROCESS_CREATE_THREAD` is not requested.
   - The target must call the chosen `ntdll` export (`--function NAME`, default
     `NtDelayExecution`) frequently enough to hit the patch within `--timeout`.
   - The prologue of that export must decode into at least 14 bytes of safe,
     position-independent instructions: no RIP-relative operands and no
     control-flow instructions in the stolen span. The injector decodes and
     validates the live target bytes and fails cleanly if not suitable.
   - The target's `ntdll.dll` export offset must match the injector's `ntdll`
     (normal for processes on the same Windows installation).
   - The target must allow changing the function page's protection via
     `VirtualProtectEx` and writing the copy-on-write image page.
2. **What the lab victim implements (test harness only)**
   - `--victim-mode delay` (default) loops calling
     `ntdll!NtDelayExecution(FALSE, -100ms)` every 100 ms until `--victim-wait`.
   - `--victim-mode sleep` loops calling `kernel32!Sleep(100)`, which reaches
     `NtDelayExecution` internally.
   - The repeating calls to `NtDelayExecution` are a **purely lab precondition**;
     it exists so the patched function is exercised deterministically. A real
     target must already be making a compatible call or the injector times out,
     restores the patch, and reports that the precondition was not observed.
3. **Real-target selection, validation, and failure**
   - Use `--pid PID [--function NAME]`. Pick an export the real target calls
     routinely (for example `NtDelayExecution`/`NtWaitForSingleObject` in a
     waiting process). Use `create_temp_file` to verify an existing target;
     `exit_error` is refused for existing PIDs.
   - The injector prints the resolved function address, every decoded prologue
     instruction, the patch bytes, and validates the prologue before modifying
     anything. Unsupported prologues or missing exports fail cleanly with
     no patch applied.
   - If the target does not call the function before `--timeout`, the injector
     reports the missing precondition and restores the original prologue bytes.
   - `print_message` output is only observable on the inherited stdout of a
     self-spawned victim.
4. **Cleanup and restoration**
   - The original prologue bytes (exact stolen span) and original page
     protection are backed up before patching and restored after the marker;
     the restored bytes are read back and compared.
   - On abort/timeout before the marker, cleanup restores the function prologue
     and protection. If no marker was observed, staged buffers are deliberately
     not freed immediately because a target thread could still be inside the
     trampoline; they are freed only after a short grace window if the marker
     appears. For a spawned victim, the victim is terminated unless
     `--keep-victim` is given, which also reclaims the staged memory.
   - On `exit_error` or process crash, the process is gone so no restoration is
     attempted. Existing `--pid` targets are never terminated.

## Build

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
```

`SHELLCODE_DIR` can be overridden, e.g. `make SHELLCODE_DIR=/path/to/shellcodes`.

## Test with exec.sh (remote Windows VM)

Run tests sequentially (`exec.sh` shares `C:\lab\in` and `C:\lab\out`):

```sh
make test                  # print_message, create_temp_file, exit_error
make test-print
make test-temp
make test-exit
```

Or manually:

```sh
BUILD=$PWD/app.exe ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--payload exit_error" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--victim-mode sleep --payload print_message" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--pid PID --function NtDelayExecution --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--function NtSetInformationThread --timeout 1000" ../../exec.sh   # graceful timeout/restore
```

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for function call / payload completion (default 5000)
--function NAME        ntdll export to patch (default NtDelayExecution)
--victim-mode MODE     delay (default) | sleep
--keep-victim          leave the spawned victim running
```

## Notes / limitations

- Core signals: remote allocation of a small executable trampoline/shellcode
  buffer, cross-process write and protection change on an `ntdll` image page,
  modified-code/image artifacts while patched, and execution inside an existing
  thread with no new-thread/APC telemetry. Original bytes/protection and staged
  buffers are restored after the marker.
- Uses a staged trampoline allocation rather than searching a module code cave;
  the patched bytes are in the `ntdll` function prologue itself.
- The stolen prologue must contain only position-independent, non-control-flow
  instructions. Functions whose first >=14 bytes include a branch, syscall,
  return, or RIP-relative access are rejected rather than relocated.
- Shellcode runs inline on the thread that called the patched function, so it
  must be compatible with that call context (`print_message`,
  `create_temp_file`, `exit_error` are). Arbitrary shellcode that blocks or
  never returns leaves the patched call in flight; the timeout cleanup does not
  free staged buffers in that case and reports it.
- Tested on the lab Windows 11 VM (build 22631.6199) with `print_message`,
  `create_temp_file`, `exit_error`, `--victim-mode sleep`, an unknown-export
  graceful failure, and a non-called function timeout/restore check. Wine is
  not a reliable environment for cross-process ntdll patching.
