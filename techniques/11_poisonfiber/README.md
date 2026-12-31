# 11. PoisonFiber (remote fiber injection)

This technique implements **PoisonFiber**-style remote fiber injection from
JanielDary's *ImmoralFiber* (`PoisonFiber`). It does not create a remote thread,
suspend a thread, set a thread context, or queue an APC. Instead it finds fibers
that the target already uses and redirects them through a register-preserving
wrapper stub:

- **`--mode redirect` (default, dormant fiber redirect):**
  1. `OpenProcess` with `PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
     PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE` (no
     `PROCESS_CREATE_THREAD`).
  2. Enumerate target threads. For each thread, `NtQueryInformationThread(
     ThreadBasicInformation)` gives the TEB; read
     `TEB->SameTebFlags` at `+0x17EE` (`HasFiberData` bit `0x004`) and
     `TEB->NtTib.FiberData` at `+0x20` (the current fiber object address).
  3. Read the current fiber object and derive the process fiber cookie:
     `base_cookie = XoredCookie ^ StackBase ^ FiberObjectAddress`.
  4. Read the PEB `NumberOfHeaps`/`ProcessHeaps`, enumerate NT heaps
     (`0xFFEEFFEE` segment signature), traverse `_HEAP_SEGMENT` entries, decode
     encoded `_HEAP_ENTRY` headers, and inspect blocks whose requested payload
     size is `0x530` bytes (the x64 fiber object allocation size).
  5. Validate each candidate as a dormant fiber by checking that
     `XoredCookie ^ StackBase ^ base_cookie == heapBlock + 0x10`, and that its
     `StackBase`/`StackLimit` are valid. Current fibers of fiber-using threads
     are excluded.
  6. Stage a wrapper stub and the payload into a remote `RW -> RX` allocation,
     plus a separate `RW` completion-marker page. The wrapper saves `RFLAGS`
     and all 15 non-RSP GPRs, calls the payload, writes the completion marker,
     restores every register and flag, and returns.
  7. Overwrite the dormant fiber's saved `CONTEXT.Rsp` with `Rsp - 8` and write
     the wrapper stub address at the new top of stack. When the target calls
     `SwitchToFiber` for that fiber, its restore `ret` pops the wrapper address,
     the wrapper executes the payload, and its final `ret` returns to the
     original resumption address (`SwitchToFiber`'s saved continuation) so the
     fiber's normal code continues.

- **`--mode fls` (user-defined FLS callback overwrite):**
  1. Using the same fiber thread/TEB discovery, read `TEB->FlsData` (`+0x17C8`)
     or `Fiber.FlsData` (`+0x510`), follow the FLS list entry linked list to
     `GLOBAL_FLS_DATA`, and read `flsCallbackChunks[]`.
  2. Parse the FLS callback table (validating the per-platform entry stride) and
     select a callback slot: `--fls-index INDEX` picks an exact slot, otherwise
     the injector prefers a callback pointing inside the target's main EXE
     module and falls back to the highest-index non-NULL callback.
  3. Stage the same wrapper stub and overwrite the selected callback pointer.
  4. Wait for the target to trigger FLS cleanup (`FlsFree`, `DeleteFiber`, or
     thread exit). When the callback fires, the wrapper runs the payload, writes
     the completion marker and returns to ntdll cleanup.
  5. Restore the original callback pointer if the slot still contains our stub
     after execution; if ntdll already cleared/reused the slot, leave it alone.

The injector never writes to target module code and does not call
`VirtualProtectEx` on target modules.

## Payload verification

The embedded test shellcodes from `~/repos/Mutagen-ICE/data/shellcodes` are
linked into `app.exe` via a generated `embedded_shellcodes.h`:

| Payload | Verification |
|---|---|
| `print_message` (default) | Wrapper completion marker observed; `MutaGen-ICE` appears in captured stdout for the self-spawned victim |
| `create_temp_file` | Wrapper completion marker observed and `%TEMP%\<target pid>.txt` exists |
| `exit_error` | Self-spawned victim exits with code `42` (no marker because the payload does not return) |

Use `--shellcode FILE` for arbitrary raw shellcode (it should return cleanly so
the wrapper can write the marker and continue the fiber), and `--pid PID` for an
existing target.

## Build and test

```sh
make                 # builds app.exe with x86_64-w64-mingw32-gcc
make test            # print_message, create_temp_file, exit_error (redirect mode)
make test-print
make test-temp
make test-exit
make test-fls        # fls mode + create_temp_file
```

Run tests sequentially (the remote harness shares `C:\lab\in\app.exe` and
`C:\lab\out`). `SHELLCODE_DIR` can be overridden if the payload `.bin` files
live elsewhere.

## Preconditions

### Required target precondition (real target)

- Same-user, x64 running process with
  `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
  PROCESS_QUERY_INFORMATION | SYNCHRONIZE`.
- At least one target thread that has actually been converted to a fiber or is
  running on a fiber (`TEB->SameTebFlags & HasFiberData`, valid
  `TEB->NtTib.FiberData` fiber object). Select a specific thread with
  `--thread-id TID` when the process has multiple fiber threads.
- **Redirect mode:** the target must have at least one valid dormant fiber
  object on an NT heap (not SegmentHeap) that the application will later
  schedule with `SwitchToFiber`. The fiber's saved `CONTEXT.Rsp` must point to
  its resumption return slot, and the stack must be writable. A real target may
  never switch to the chosen fiber, in which case the injector times out and
  restores a still-pending redirect best-effort. Use `--fiber-address HEX` to
  choose a specific discovered dormant fiber object.
- **FLS mode:** the target must use Fiber Local Storage with a callback table,
  and must eventually free the selected FLS index, delete the fiber, or exit
  the thread. User callbacks are normally allocated in the application EXE or a
  non-system DLL; choose explicitly with `--fls-index INDEX` if auto-selection
  picks the wrong slot.
- **Platform/layout assumptions:** x64 Windows 10/11 fiber layout (`Fiber`
  object size `0x530`, `CONTEXT.Rsp` at fiber `+0xC8`, `CONTEXT.Rip` at
  `+0x128`, `FlsData` at `+0x510`, `XoredCookie` at `+0x520`, TEB
  `SameTebFlags` at `+0x17EE`, `FlsData` at `+0x17C8`). The FLS callback entry
  stride is `0x18` on Windows 11 build >= 22000 and `0x10` on older builds; the
  injector validates the stride before patching. Segment heaps are skipped; an
  NT heap is required because the heap entry decoding uses the NT heap segment
  layout. Tested on Windows 11 23H2 (build 22631). Other builds may differ and
  the injector fails cleanly if no validated fiber/FLS table is found.

### What the lab victim implements

`app.exe --victim --victim-mode fiber` is a test harness, not a generic real
target. It:

- calls `ConvertThreadToFiber(NULL)` on the main thread,
- creates a secondary fiber with `CreateFiberEx` (64 KiB committed stack) whose
  routine sleeps 250 ms and calls `SwitchToFiber` back to the primary fiber,
- runs the secondary fiber once during startup so it is a started dormant fiber
  saved inside `SwitchToFiber`, then leaves it dormant until 1200 ms after
  startup and repeatedly switches between the two fibers thereafter,
- allocates an FLS index with `FlsAlloc(victim_fls_callback)` and calls
  `FlsFree` at 2500 ms after startup to trigger the user callback deterministically.

These fiber/FLS states exist solely as lab preconditions. A real target must
already use fibers (and FLS for `--mode fls`) and naturally schedule the dormant
fiber or free/clean up the FLS callback.

### Real-target selection and failure behavior

Use `--pid PID` (optionally `--thread-id TID`, `--fiber-address HEX`,
`--fls-index INDEX`). The injector enumerates and validates threads at runtime
and prints the TID, TEB, current fiber object and derived cookie, the NT heap
scan counts and discovered dormant fiber addresses, or the resolved
`GLOBAL_FLS_DATA` and callback table entries. If no thread has `HasFiberData`,
no validated dormant fiber is found, no FLS data/callback table is present, or
the selected fiber/callback does not trigger within `--timeout`, the injector
reports the missing precondition and exits nonzero. For existing targets verify
with `create_temp_file` rather than relying on inherited stdout.

## Cleanup and restoration

- The wrapper stub saves/restores `RFLAGS` and all GPRs around the payload, so a
  returning payload leaves the fiber's register state intact. Its final `ret`
  consumes the original resumption address and the fiber continues normally.
- After the completion marker plus a 200 ms settle window, the injector frees
  the staged stub/shellcode and marker buffers, restores `FiberContext.Rsp` if
  it is still the injected value (the target overwrites it on its next switch
  away), and confirms the target is still running.
- In FLS mode the original callback pointer is written back only if the slot
  still contains our stub; if ntdll cleared the slot when freeing the FLS index,
  no restore is performed.
- On timeout, a still-pending redirect is restored best-effort (saved
  `Context.Rsp` and stack word) and a still-stub FLS callback is restored. If a
  delayed trigger could already be in flight, staged buffers are intentionally
  left allocated and reported.
- `exit_error` terminates the self-spawned victim; remote buffers are not freed
  in that case because the target is gone. Spawned victims are terminated during
  cleanup unless `--keep-victim` is supplied.

## Options

```
--pid PID              inject into existing process (default: spawn --victim)
--payload NAME         print_message | create_temp_file | exit_error
--shellcode FILE       raw shellcode file instead of embedded payload
--victim-wait MS       victim lifetime (default 20000)
--timeout MS           wait for payload execution (default 5000)
--mode NAME            redirect (dormant fiber, default) | fls (FLS callback)
--fls-index INDEX      explicit FLS callback slot for --mode fls
--fiber-address HEX    explicit dormant fiber object address for redirect mode
--thread-id TID        select a specific target thread using fibers
--victim-mode fiber    victim mode for --victim/spawned victim (default)
--keep-victim          leave the spawned victim running
```
