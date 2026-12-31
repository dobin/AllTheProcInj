# 7. LOTP — Living off the Process (in-process ROP writes + thread hijack)

`OpenProcess` -> module snapshot + gadget scan (`VirtualQueryEx` /
`ReadProcessMemory`) -> existing RWX scan (`VirtualQueryEx`) ->
`WriteProcessMemory` (only ROP chain, tiny chunk stubs, restore stub, saved
`CONTEXT`, marker, fake-stack pointers) -> `SuspendThread` ->
`GetThreadContext` -> `SetThreadContext` (`RIP` = first stub, `RSP` = ROP chain)
-> `ResumeThread` -> remote `mov [rax], r8; ret` writes the payload in 8-byte
chunks -> `pop rsp; ret` pivots to a fake stack -> shellcode runs -> restore
stub writes a completion marker and calls `ntdll!NtContinue` with the saved
original `CONTEXT` -> injector restores the original RWX bytes.

No `VirtualAllocEx`, no new RWX allocation, no `CreateRemoteThread`, and no APC
are used. `WriteProcessMemory` writes the control structures into an **existing**
`PAGE_EXECUTE_READWRITE` region; the shellcode bytes are placed at their final
destination indirectly by the target's own `mov [rax], r8; ret` gadget executed
by the hijacked thread.

## Mechanism

1. **Module enumeration + gadget scan.** Enumerate the target's loaded modules
   with `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)` / `Module32FirstW/NextW`.
   For each module's committed executable pages, `VirtualQueryEx` +
   `ReadProcessMemory` scans offline-computed byte patterns:
   - write gadget: `4C 89 00 C3` = `mov [rax], r8; ret`
   - pivot gadget: `5C C3` = `pop rsp; ret`

   Gadget offsets are module/build dependent; nothing is hardcoded. The
   injector prints the found address as `module+offset` and fails cleanly
   without modifying the target if either gadget is absent.

2. **Existing RWX region discovery.** `VirtualQueryEx` walks the target address
   space for committed `PAGE_EXECUTE_READWRITE` regions of at least `0x1000`
   bytes. Candidates are printed (base, size, module or `<private>`). By default
   the largest candidate that fits the layout is selected; `--rwx-base ADDR`
   forces the region containing a known/JIT address. If no region is large
   enough, injection fails cleanly and reports the required size. No
   `VirtualAllocEx` fallback is performed.

3. **In-region layout.** For payload size `N`, `chunks = ceil(N / 8)` and the
   selected existing RWX region is partitioned into:

   ```
   [shellcode dst]  shellcode bytes (chunks * 8, written only by remote gadget)
   [ROP chain]      (2*chunks + 1) qwords:
                      for each chunk i:
                        (if i > 0) stub_i
                        write gadget
                      pop rsp; ret
                      fake_stack_ptr
   [chunk stubs]    chunks * 32 bytes, each:
                      mov r8, <8-byte shellcode chunk>   ; 49 B8 imm64
                      mov rax, <shell_addr + i*8>       ; 48 B8 imm64
                      ret                               ; C3
   [restore stub]   writes marker, calls NtContinue(saved_CX, FALSE)
   [saved CONTEXT]  original CONTEXT captured after SuspendThread
   [marker]         32-bit completion marker 0x50544f4c ("LOTP")
   [fake stack]     0x4000-byte page-aligned area; pivot RSP = top - 0x10:
                      [pivot RSP]     = shellcode address
                      [pivot RSP + 8] = restore stub address
   ```

   The whole layout requires about 20–24 KiB for the embedded payloads
   (`0x4000` fake stack included). The original bytes of the entire used span
   are read with `ReadProcessMemory` and backed up locally **before** staging,
   then restored after completion.

4. **Indirect payload writes.** After `SuspendThread` / `GetThreadContext`, the
   injector stages the ROP chain and stubs via `WriteProcessMemory`:
   - `RIP` is set to stub 0; `RSP` is set to the ROP chain.
   - stub 0 loads `R8 = chunk[0]`, `RAX = shell_addr`, `ret` pops the write
     gadget; the gadget executes `mov [rax], r8; ret` and pops stub 1.
   - each following stub loads the next 8-byte chunk and `shell_addr + i*8`,
     then returns to the same gadget. The gadget writes exactly the chunk and
     returns to the next stub/entry.
   - after the final gadget write, the chain hits `pop rsp; ret`, pivoting
     `RSP` to `fake_stack_ptr`; its `ret` jumps to the completed shellcode with
     standard x64 function-entry alignment (`RSP % 16 == 8`, `[RSP]` = restore
     stub).

5. **Cleanup and thread restoration.** When the shellcode returns, its `ret`
   enters the restore stub, which writes the completion marker and calls
   `ntdll!NtContinue` with the saved original `CONTEXT` (`CONTEXT_ALL` captured
   before hijack), so the hijacked thread resumes at its original `RIP`/`RSP`
   with original registers/flags restored. After observing the marker the
   injector waits `RESTORE_SETTLE_MS` (250 ms) and writes the backed-up original
   RWX bytes back via `WriteProcessMemory`, then verifies the payload side
   effect. The remote NtContinue address is resolved as
   `target ntdll base + local ntdll export offset`.

## Payload verification

By default the injector spawns its own benign victim process, injects into it
by PID, and waits for the payload side effect. Handles are inherited so test
shellcode output appears in captured stdout.

| Payload | Verification |
|---|---|
| `print_message` (default) | `MutaGen-ICE` appears on stdout; completion marker confirms the ROP chain/restore stub ran; read-back of the RWX shellcode area matches the payload bytes written by the gadget |
| `create_temp_file` | `%TEMP%\<victim pid>.txt` exists after completion + RWX byte restore |
| `exit_error` | victim exits with code `42`; no marker/restore because `ExitProcess` does not return (self-spawned victims only; refused for `--pid`) |

The three `.bin` files are embedded into `app.exe` at build time (generated
`embedded_shellcodes.h`), because `exec.sh` only uploads the single executable.
Use `--shellcode FILE` for arbitrary raw returning shellcode and `--pid PID` for
an existing process.

## Preconditions: lab victim vs real target

1. **Required target precondition**
   - Same-user running x64 process with access rights
     `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
     PROCESS_QUERY_INFORMATION | SYNCHRONIZE` and thread rights
     `THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME` (plus
     query rights for validation). `PROCESS_CREATE_THREAD` is not requested.
   - Loaded modules must contain both exact gadgets in committed executable
     pages: `mov [rax], r8; ret` (`4C 89 00 C3`) and `pop rsp; ret`
     (`5C C3`). Offsets vary by Windows build/module; the injector scans the
     live target and fails cleanly if either gadget is not found.
   - The target must already have a committed `PAGE_EXECUTE_READWRITE` region
     large enough for the full layout including the `0x4000` fake stack
     (~20–24 KiB for embedded payloads; required size is calculated per
     payload and reported). The region is **temporarily overwritten** (control
     data/ROP/stubs/fake stack). It must be a scratch/disposable RWX/JIT-like
     region; the injector backs up and restores the exact used span, but
     another live target thread using that region concurrently can race with
     the staging.
   - An existing suspendable, non-terminated thread is needed. Arbitrary real
     processes may not have a safe idle/waiting thread; use `--thread-id TID`
     for a known one—safety of an arbitrary thread cannot be proven remotely.
   - `ntdll.dll` must be present in the target module list (needed to resolve
     `NtContinue` by local/remote export offset).
2. **What the lab victim implements (test harness only)**
   - `--victim-mode rwx` (default) allocates a 64 KiB
     `PAGE_EXECUTE_READWRITE` region via `VirtualAlloc` and creates an idle
     worker thread named `procinj-lotp-worker` that loops in `Sleep(50)`.
   - `--victim-mode sleep` allocates the same 64 KiB RWX region and uses the
     sleeping main thread as the hijack target (no extra worker).
   - In both modes the victim keeps the RWX region unused and zero-filled.
     This region and (for `rwx`) the extra worker thread are **purely lab
     preconditions** and must not be assumed of a real target. The victim
     itself only prints its setup lines and sleeps until `--victim-wait`.
   - In the lab run, the gadgets happen to be found in the victim's
     statically-linked `app.exe` module (that build contains the byte
     sequences); on a real target they will be found wherever the live scan
     locates them, typically in a Windows system DLL.
3. **Real-target selection, validation, and failure**
   - `--pid PID [--thread-id TID] [--rwx-base ADDR]`.
   - The injector always reports module scan results / gadget module+offset
     and every RWX candidate. If gadgets are missing, it aborts before writing
     anything. If no RWX region fits (or `--rwx-base` does not point into an
     existing RWX region), it reports the required size / available candidates
     and aborts without allocating alternative memory.
   - Without `--thread-id` the injector lists usable non-terminated,
     non-suspended threads and picks the first; with `--thread-id` it
     validates that specific thread and fails with a specific reason if it is
     missing, terminated, suspended, or inaccessible.
   - Payloads fail on `--timeout` if the thread does not complete the ROP
     chain; `exit_error` is refused on an existing `--pid`. Use
     `create_temp_file` to verify an existing target (for `print_message`
     stdout is generally not observable remotely).
4. **Cleanup and restoration**
   - The used span of the existing RWX region is backed up before staging and
     restored byte-for-byte after the completion marker + 250 ms settle window.
   - The restore stub's `NtContinue` restores the full original `CONTEXT_ALL`
     (`RIP`, `RSP`, GPRs, flags and extended context), so the hijacked thread
     resumes normally.
   - On an abort while the thread is still suspended, the injector restores the
     original thread context and the RWX backup, then resumes the thread.
   - On timeout **after** resume, the thread may still be executing the staged
     ROP chain/stubs/stack, so the injector deliberately leaves the existing
     RWX region modified and reports that; it does not blindly overwrite live
     staged code. On process exit (`exit_error` or a crash) restoration is
     impossible and skipped.
   - Spawned victims are terminated unless `--keep-victim` is given; existing
     `--pid` targets are never terminated.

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
BUILD=$PWD/app.exe ARGS="--pid PID --payload create_temp_file" ../../exec.sh
BUILD=$PWD/app.exe ARGS="--pid PID --thread-id TID --rwx-base ADDR --payload create_temp_file" ../../exec.sh
```

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for execution / verification (default 5000)
--thread-id TID        hijack this specific thread
--victim-mode MODE     rwx (default) | sleep (for --victim or spawned victim)
--rwx-base ADDR        force the existing RWX region containing ADDR
--keep-victim          leave the spawned victim running
```

Writes a diagnostic trace to stdout: required precondition, payload/chunk
count, module count, gadget module+offset, remote NtContinue resolution, RWX
candidates, selected region and layout, target thread, original context,
backup span, each control-staging write, `SetThreadContext`/`ResumeThread`,
marker/exit observation, indirect-write read-back, RWX byte restoration,
payload verification, and cleanup.

## Notes / limitations

- Core signals: remote module/code scanning (`ReadProcessMemory`), existing
  RWX region modification with `WriteProcessMemory` for small control data,
  `SuspendThread`/`GetThreadContext`/`SetThreadContext`/`ResumeThread`, and
  execution of a ROP chain on a fake stack. It avoids fresh RWX allocation,
  remote thread creation, and APC, but is not a memory-write-free technique and
  leaves thread-context-manipulation telemetry.
- The write gadget encoding is fixed to `mov [rax], r8; ret` and the pivot to
  `pop rsp; ret`; if the target's loaded modules lack them (or an alternative
  encoding is needed), the injector fails rather than substituting another
  gadget. The scan accepts matches anywhere in executable bytes, not just on
  instruction boundaries; both patterns were validated on the lab VM.
- Existing RWX region must be scratch-safe and large enough; a target with only
  a 4 KiB RWX page or no RWX region is rejected. The injector writes control
  data/stubs/ROP/context/fake stack into that region—only the payload chunk
  delivery itself is indirect via the gadget.
- The fake stack is 16 KiB (`0x4000`); arbitrary shellcode needing more stack
  than that should not be used. `--shellcode` payloads larger than ~12 KiB
  will exceed the default lab victim's 64 KiB region layout.
- Tested on the lab Windows 11 23H2 VM (build 22631.6199) with
  `print_message`, `create_temp_file`, `exit_error`, `--victim-mode sleep`, and
  a forced invalid `--rwx-base` graceful-failure check. Wine is not a reliable
  environment for cross-process module/gadget scanning and thread-context ROP
  hijacking.
