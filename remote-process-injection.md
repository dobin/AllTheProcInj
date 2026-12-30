# Shellcode-Based Remote Process Injection — archeotech `maldev` notebook

**Filter applied:** only techniques that (1) inject **position-independent shellcode** into an **already-running remote process**, and (2) are usable as a **C2 post-exploitation injection module** (take a target PID/handle, stage payload, trigger execution). Excluded: process creation/suspended-process tricks, file/PE planting, parameter poisoning, DLL/PE loaders, .NET/CLR, COM, local-only and kernel-mode techniques.

All references come from the `maldev` notebook. See [Deliberately excluded](#deliberately-excluded) for what was removed and why.

---

## Quick index

| # | Technique | Execution trigger | Target / precondition | Coverage |
|---|---|---|---|---|
| 1 | Classic remote-thread shellcode injection | `CreateRemoteThread` / `NtCreateThreadEx` / `RtlCreateUserThread` | Any running PID with VM write + thread rights | Dedicated |
| 2 | Section mapping injection | Remote thread into mapped section view | Any running PID; `NtCreateSection` + `NtMapViewOfSection` | Dedicated |
| 3 | APC queue injection | `QueueUserAPC` / `NtQueueApcThread*` | Running PID with a thread that drains APCs (or special-user APC) | Dedicated |
| 4 | Thread execution hijacking | Suspend → get/set context → resume | Running PID with an existing thread | Dedicated |
| 5 | Phantom Call / `RtlRemoteCall` | Victim thread switched to crafted stack; API/shellcode call | Running PID with a thread; `THREAD_GET/SET_CONTEXT` | Dedicated |
| 6 | Waiting Thread Hijacking (WTH) | Overwrite return address on a waiting thread's stack | Running PID with a waiting/pool thread | Dedicated |
| 7 | LOTP (Living off the Process) | In-process ROP writes + thread hijack into shellcode | Running PID with existing RWX region/gadgets | Dedicated |
| 8 | Threadless injection | Patch target function flow to code-cave/trampoline shellcode | Running PID using a patched `ntdll` function | Dedicated |
| 9 | Thread Name-Calling (+ RPC proxy variant) | Thread-description staging, then APC (`NtQueueApcThreadEx2`) | Running PID; avoids `PROCESS_VM_WRITE` | Dedicated |
| 10 | PoolParty (thread-pool injection) | Hijack/insert thread-pool work items | Running PID with a worker factory / pool | Dedicated |
| 11 | Remote fiber injection (PoisonFiber) | Overwrite remote fiber context/stack/FLS callback | Running PID that uses fibers | Dedicated |
| 12 | Extra Window Bytes (`CTray` hijack) | Post window message → hijacked `WndProc` | Running `explorer.exe` GUI session | Dedicated |
| 13 | KernelCallbackTable injection | GUI callback via overwritten callback table | Running GUI process | Dedicated |
| 14 | Control-flow hijacking via data pointers | Overwrite writable KnownDll function pointer | Running process that exercises the pointer* | Dedicated |
| 15 | Module Stomping | Shellcode overwrites loaded DLL `.text`; thread/APC starts there | Running PID with a loaded DLL | Dedicated |
| 16 | Module Shifting | Stomp host DLL section, execute, restore bytes | Running PID with a loaded DLL | Dedicated |
| 17 | Module Overloading / DLL Hollowing (shellcode payload) | Map `SEC_IMAGE` view, overwrite with shellcode, execute | Running PID; uses legitimate DLL on disk | Dedicated |
| 18 | DLL `.text` overwrite (image-backed code cave) | Write shellcode into existing `.text`; `CreateRemoteThread` | Running PID with a loaded DLL | Dedicated |
| 19 | Mockingjay (remote RWX section) | Shellcode into existing RWX section; normal control flow triggers | Running PID loading a DLL with an RWX section | Dedicated |

\* Entry 14's trigger relies on normal COM proxy activity. It is not COM registration/surrogate injection, but if you want **zero COM dependency**, skip it; noted explicitly in the entry.

---

# Detailed techniques

## 1. Classic remote-thread shellcode injection
- **Mechanism:** Open a running process, allocate executable memory, write shellcode, and create a remote thread at the buffer. The canonical `T1055` baseline and the housing for most other triggers (APC/thread-pool/hijack ≈ replace the final "execute" step).
- **Key primitives:** `OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread`; native variants `NtAllocateVirtualMemory` → `NtWriteVirtualMemory` → `NtCreateThreadEx` / `RtlCreateUserThread` / `EtwpCreateEtwThread`. Optional `VirtualProtectEx` RW→RX instead of RWX.
- **Implementation / OPSEC notes:**
  - Needed rights: `PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` (plus query/synchronize as needed).
  - Highest-signal artefacts: cross-process allocation/write, private executable memory, thread start outside `MEM_IMAGE` (Get-InjectedThread-style detection).
  - C2-friendly: takes an arbitrary PID; works with encrypted shellcode, chunked writes, direct/indirect syscalls, and sleep masking afterward.
- **References:** [Process Injection Part I](https://3xpl01tc0d3r.blogspot.com/2019/08/process-injection-part-i.html), [Part II](https://3xpl01tc0d3r.blogspot.com/2019/09/process-injection-part-ii.html), [Part III](https://3xpl01tc0d3r.blogspot.com/2019/10/process-injection-part-iii.html), [Part V](https://3xpl01tc0d3r.blogspot.com/2019/12/process-injection-part-v.html), [Beyond the APIs](https://medium.com/@ronepstein7/beyond-the-apis-a-windows-internals-deep-dive-into-process-injection-afeb4d756bdd), [Ne0nd0g/go-shellcode](https://github.com/Ne0nd0g/go-shellcode), [3xpl01tc0d3r/ProcessInjection](https://github.com/3xpl01tc0d3r/ProcessInjection)

## 2. Section mapping injection
- **Mechanism:** Create a kernel-backed section object, map a writable view in the injector and an executable view in the target with `NtMapViewOfSection`. Copy shellcode into the local view; it mirrors into the target's view without `WriteProcessMemory`. Execute with a remote thread (`RtlCreateUserThread` / `CreateRemoteThread` / `NtCreateThreadEx`) at the remote view address.
- **Key primitives:** `NtCreateSection(SEC_COMMIT, PAGE_EXECUTE_READWRITE)`, local `NtMapViewOfSection` (RW), remote `NtMapViewOfSection` (RX), `memcpy` into local view, `RtlCreateUserThread` or `NtCreateThreadEx`.
- **Implementation / OPSEC notes:**
  - Avoids a remote RWX allocation by using separate RW-local and RX-remote views; still produces section-handle + mapped-view + remote-thread telemetry.
  - Works on any running PID with section/VM rights; no dependence on target modules or GUI/thread-pool state.
  - Payloads with self-modifying stubs may require an RWX section (`msfvenom` in the PoC). Remember to `NtUnmapViewOfSection`/close handles if cleaning up.
- **References:** [NtCreateSection + NtMapViewOfSection Code Injection](https://www.ired.team/offensive-security/code-injection-process-injection/ntcreatesection-+-ntmapviewofsection-code-injection), [Process Injection Mapped Sections](https://trustedsec.com/blog/malware-series-process-injection-mapped-sections), [0xdbgman — Shellcode Loaders](https://0xdbgman.github.io/posts/shellcode-loaders-the-art-of-execution/)

## 3. APC queue injection
- **Mechanism:** Stage shellcode in the target, then queue a user APC to one of its threads. Ordinary user APCs run only when the target thread enters an alertable wait; newer special-user APC variants (`QueueUserAPC2` / `NtQueueApcThreadEx2` with special-APC flags) remove the alertable-wait requirement and run the APC when the thread returns to user mode.
- **Key primitives:** `OpenProcess` + `VirtualAllocEx`/`WriteProcessMemory` staging; `QueueUserAPC`, `NtQueueApcThread`, `NtQueueApcThreadEx`, `NtQueueApcThreadEx2`; optionally `NtTestAlert`.
- **Implementation / OPSEC notes:**
  - For plain `QueueUserAPC`, select threads known to be alertable (main GUI thread, `SleepEx`, thread-pool threads, or create an alertable condition via API call).
  - Special-user APC is the reliable C2 route for arbitrary running threads; queueing is cross-process and high-signal, so pair with indirect syscalls / call-stack work if needed.
  - Works on any running PID with a valid thread; no new thread is created and the thread's start address stays legitimate.
- **References:** [EDR Evasion APC Queue Injection in Rust](https://fluxsec.red/apc-queue-injection-rust), [APC Injection write-up](https://ry0dan.github.io/malware%20development/Malware-Development-Crafting-Digital-Chaos-09/), [Friends-Security/RedirectThread](https://github.com/Friends-Security/RedirectThread), [Thread Name-Calling](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)

## 4. Thread execution hijacking
- **Mechanism:** Pick a thread in the running target, suspend it, read its `CONTEXT`, overwrite `RIP` (and `RSP`/argument registers as needed) to the staged shellcode or a small stub, then resume it. Optionally restore the original context afterward.
- **Key primitives:** `OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME)` → `SuspendThread` → `GetThreadContext` → `SetThreadContext` → `ResumeThread`; `VirtualAllocEx`/`WriteProcessMemory` for payload.
- **Implementation / OPSEC notes:**
  - Avoids creating a new thread, but `SetThreadContext` emits ETW (`Microsoft-Windows-Kernel-Audit-API-Calls`, Threat-Intelligence) and suspension/resume is visible.
  - x64 caveats: `SetThreadContext` cannot directly set volatile registers like `RCX`; use a tiny stub or ROP gadget if arguments/stack setup are needed. Preserve stack alignment (16-byte at call boundaries) and restore context for stability.
  - Target selection matters: choose a thread you can suspend safely without deadlocking the process.
- **References:** [Thread Hijacking techniques](https://ry0dan.github.io/malware%20development/Malware-Development-Crafting-Digital-Chaos-08/), [RedirectThread](https://github.com/Friends-Security/RedirectThread), [Living off the Process](https://g3tsyst3m.com/lotp/Living-off-the-Process/), [Thread Hijacking Iceberg](https://sabotagesec.com/thread-hijacking-iceberg-deep-dive-into-phantom-call-rtlremotecall/)

## 5. Phantom Call / `RtlRemoteCall`
- **Mechanism:** Thread-hijack family that executes a chosen function in the target by switching the victim thread onto an attacker-crafted remote stack with a valid x64 call frame (16-byte aligned `RSP`, 32-byte shadow space, four args in `RCX/RDX/R8/R9`, safe return address), then restores execution via `NtContinue`. The function pointer can be a staged shellcode address or an API. `ntdll!RtlRemoteCall` is an undocumented primitive for a similar purpose.
- **Key primitives:** `GetThreadContext`/`SetThreadContext`, remote stack + argument buffer (`VirtualAllocEx`/`WriteProcessMemory`), `NtContinue`, optional `ntdll!RtlRemoteCall`.
- **Implementation / OPSEC notes:**
  - `RtlRemoteCall` is constrained by CFG and arg-count limits (x64); the weaponization pattern passes one pointer to a buffer holding `restore CONTEXT + function pointer + args` and uses a small callsite stub.
  - Stack alignment mistakes crash targets (e.g. `MOVDQA` faults in `ucrtbase`).
  - Useful when `CreateRemoteThread`/APC is blocked or when you want a one-shot function/shellcode call without a new thread.
- **References:** [Thread Hijacking Iceberg: Phantom Call & RtlRemoteCall](https://sabotagesec.com/thread-hijacking-iceberg-deep-dive-into-phantom-call-rtlremotecall/)

## 6. Waiting Thread Hijacking (WTH)
- **Mechanism:** Pick a thread blocked in a syscall wait (e.g. thread-pool `WrQueue` waiting in `NtWaitForWorkViaWorkerFactory` or `GetQueuedCompletionStatus`). Overwrite the return address on its stack so that when the wait returns, control flows into shellcode. A stub preserves registers/flags and jumps back to the original return target.
- **Key primitives:** `NtQuerySystemInformation(SystemProcessInformation)` to find waiting threads; `OpenProcess` with VM read/write/alloc; `OpenThread(THREAD_GET_CONTEXT)`; `ReadProcessMemory`/`WriteProcessMemory` to the remote stack; return-target validation against `ntdll`/`kernel32`/`kernelbase`.
- **Implementation / OPSEC notes:**
  - Avoids `SuspendThread`/`ResumeThread`, `SetThreadContext`, and APCs entirely, and needs only `THREAD_GET_CONTEXT` (no `THREAD_SET_CONTEXT`/`THREAD_SUSPEND_RESUME`).
  - Works well against medium-integrity x64 processes with thread pools; requires locating the right stack/return slot, so version/stack-walk logic is the hard part.
  - The post also suggests splitting allocation/write/protect/hijack across child processes to break process-centric behavioral signatures.
- **References:** [Waiting Thread Hijacking](https://research.checkpoint.com/2025/waiting-thread-hijacking/)

## 7. LOTP — Living off the Process (in-process ROP writes + thread hijack)
- **Mechanism:** Reuse what already exists in the target: an existing RWX region, existing ROP gadgets in loaded modules, and an existing thread. Shellcode is written indirectly in 8-byte chunks via a gadget such as `mov [rax], r8; ret` with tiny per-chunk stubs, rather than `WriteProcessMemory` for the payload. Then `SuspendThread`/`GetThreadContext`/`SetThreadContext` redirects `RIP` to the ROP chain and `RSP` to a fake stack; `pop rsp; ret` pivots into the written shellcode.
- **Key primitives:** module enumeration + `ReadProcessMemory` gadget scanning, `VirtualQueryEx` for RWX regions, `CreateToolhelp32Snapshot`, `SuspendThread`/`GetThreadContext`/`SetThreadContext`, `pop rsp; ret` pivot.
- **Implementation / OPSEC notes:**
  - Lowers `WriteProcessMemory` payload-write volume and avoids fresh RWX allocation, at the cost of thread-context telemetry and writes to an existing RWX page.
  - Best on targets with a pre-existing RWX region (e.g. JIT/self-modifying modules); gadget offsets are module/version dependent.
  - Still shellcode-based; payload is staged in remote memory and executed via the hijacked thread.
- **References:** [Living off the Process (LOTP)](https://g3tsyst3m.com/lotp/Living-off-the-Process/)

## 8. Threadless injection
- **Mechanism:** Avoid new thread creation by patching execution flow near a commonly used `ntdll` function in the target so that a normal call to that function reaches a code-cave/trampoline containing shellcode. The trampoline runs the payload and returns/jumps back to the original function.
- **Key primitives:** `WriteProcessMemory`/`VirtualProtectEx` to patch function prologues or locate a code cave; `ntdll` export/code-cave discovery; trampoline stub; no `NtCreateThread`/`CreateRemoteThread`.
- **Implementation / OPSEC notes:**
  - Usable on running processes that frequently call the chosen `ntdll` function; choose a function whose call context is compatible with running shellcode.
  - Trade-off: removes thread-creation telemetry but creates modified-code/image artifacts and risks crashes if the function is hit in an incompatible state. Plan restoration.
  - The notebook presents it as part of an EDR-evasion loader blueprint (PEB export walking, hardware-breakpoint/VEH hook bypass, Halo's Gate/HWSyscalls, drip allocation).
- **References:** [Process injection in 2023, evading leading EDRs](https://vanmieghem.io/process-injection-evading-edr-in-2023/), [RustPack intro](https://www.msecops.de/blog/posts/rustpack-intro/)

## 9. Thread Name-Calling (+ RPC Proxy variant)
- **Mechanism:** Stage shellcode in the target without `PROCESS_VM_WRITE`: `SetThreadDescription` stores attacker bytes in the kernel-backed thread name (`_ETHREAD->ThreadName`), then the target is made to call `GetThreadDescription`, which allocates heap memory and copies the name data into its working set. Execution is via APC, typically `NtQueueApcThreadEx2`/`QueueUserAPC2` (special-user APC, no alertable-wait requirement), optionally using `RtlDispatchAPC` as a proxy callback. The RPC Proxy variant adds an RPC server/helper DLL split and chunking for large payloads, using an unused PEB offset as pointer scratch.
- **Key primitives:** `SetThreadDescription`/`GetThreadDescription` (`ThreadNameInformation`), `NtSetInformationThread`/`NtQueryInformationThread`, `NtQueueApcThreadEx2`/`QueueUserAPC2`, `RtlDispatchAPC`, `VirtualProtectEx` for RX transition; RPC variant: `ncalrpc`, `RtlMoveMemory`, encrypted shellcode, PEB scratch offset.
- **Implementation / OPSEC notes:**
  - Avoids `PROCESS_VM_WRITE`/`WriteProcessMemory` telemetry; uses newer/less-monitored APIs.
  - Still needs protection change to execute and an APC execution step; ETW thread-name events are the natural detection correlation.
  - Works on running processes with at least one thread; good fit for C2 when VM-write rights are restricted or `WriteProcessMemory` is heavily alerted.
- **References:** [Thread Name-Calling — using Thread Name for offense](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/), [RPC Proxy Injection Part II: Breaking Elastic EDR Telemetry](https://medium.com/@s12deff/rpc-proxy-injection-part-ii-breaking-elastic-edr-telemetry-7eac298508c2)

## 10. PoolParty (thread-pool injection)
- **Mechanism:** SafeBreach Labs' set of eight techniques that execute shellcode in a running process by abusing user-mode thread-pool internals instead of creating a thread. Variants overwrite a worker factory's start routine and/or insert crafted work items (`TP_WORK`, `TP_WAIT`, `TP_IO`, `TP_ALPC`, `TP_JOB`, `TP_DIRECT`, `TP_TIMER`) into the target's thread-pool structures. Normal thread-pool activity (timer expiry, I/O completion, ALPC, job assignment, event signaling) then dispatches the shellcode.
- **Key primitives:** `NtCreateWorkerFactory`, `NtQueryInformationWorkerFactory`, `NtSetInformationWorkerFactory`, `DuplicateHandle`, remote allocation/write of shellcode and `TP_*` structures, worker-factory/queue list manipulation, `NtSetIoCompletion`, timer queue.
- **Implementation / OPSEC notes:**
  - Aimed at the gap where allocation/write primitives are tolerated and detections focus on thread-creation/APC execution primitives.
  - High implementation complexity: structure layouts/offsets are Windows-version-specific and handle duplication must be right.
  - Works on running PIDs with a worker factory (most modern processes); ideal C2 shellcode injection primitive if you can maintain version-specific offsets.
  - Detection: anomalous worker-factory/thread-pool manipulation, handle duplication, execution starting from thread-pool worker threads.
- **References:** [SafeBreach-Labs/PoolParty](https://github.com/SafeBreach-Labs/PoolParty), [The Pool Party You Will Never Forget](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/), [Cobalt Strike 4.12](https://www.cobaltstrike.com/blog/cobalt-strike-412-fix-up-look-sharp)

## 11. Remote fiber injection (PoisonFiber)
- **Mechanism:** Remotely enumerate processes/threads using Windows fibers, find dormant fiber objects on the target's heap, and trigger execution by overwriting the fiber `CONTEXT`/stack or resumption code, or by hijacking Fiber Local Storage (FLS) callbacks. `PoisonFiber` is the remote-injection technique; `PhantomThread` is a companion call-stack-masking evolution.
- **Key primitives:** remote TEB scan for `HasFiberData`, remote heap enumeration/validation via `XoredCookie`/`FiberData`, fiber `CONTEXT`/stack overwrite, FLS callback table modification, `RtlUserFiberStart`/`TEB->SameTebFlags` artifact handling.
- **Implementation / OPSEC notes:**
  - Executes shellcode in a running process without creating a new thread or using APCs; target must already use fibers (or have dormant fiber objects).
  - Less common subsystem, so detection coverage varies; requires stable heap-object discovery and structure offsets.
  - PhantomThread additionally removes `HasFiberData`/`RtlUserFiberStart` artifacts and masks active/dormant fibers for scanner evasion.
- **References:** [JanielDary/ImmoralFiber (PoisonFiber & PhantomThread)](https://github.com/JanielDary/ImmoralFiber)

## 12. Extra Window Bytes (`CTray` hijack)
- **Mechanism:** GUI-based shellcode execution in running `explorer.exe`. `Shell_TrayWnd` stores a `CTray` object pointer in its Extra Window Bytes (index 0), read/written via `GetWindowLongPtr`/`SetWindowLongPtr`. The injector reads the original `CTray`/vtable, allocates memory in explorer, writes a modified `CTray` object whose `WndProc` points to shellcode, and swaps the extra-bytes pointer. Posting a window message (`WM_CLOSE`) triggers the hijacked `WndProc`; restoring the original pointer avoids instability.
- **Key primitives:** `FindWindow`/`GetWindowThreadProcessId`, `OpenProcess`, `ReadProcessMemory`/`WriteProcessMemory`, `VirtualAllocEx`, `GetWindowLongPtr`/`SetWindowLongPtr` (index 0), `PostMessage(WM_CLOSE)`, `CTray` vtable layout.
- **Implementation / OPSEC notes:**
  - Message-triggered, no remote thread; shellcode pointer is reached through a legitimate GUI callback path.
  - Explorer/GUI-version specific; UIPI/integrity-level considerations apply.
  - Hotkey/window-message trigger is easy to drive from a C2 as a one-shot execution primitive.
  - Detection: cross-process GUI memory writes, extra-window-bytes/vtable tampering in explorer.
- **References:** [Windows Process Injection: Extra Window Bytes (modexp, archived)](https://web.archive.org/web/20190428161440/https://modexp.wordpress.com/2018/08/26/process-injection-ctray/)

## 13. KernelCallbackTable injection
- **Mechanism:** Overwrite the target's `KernelCallbackTable` (or an entry in it) in the PEB/win32k callback structures so a normal GUI callback path redirects execution to shellcode. Used by FinFisher/FinSpy in `winlogon.exe` and included in `3xpl01tc0d3r`'s ProcessInjection tool.
- **Key primitives:** locate the `KernelCallbackTable` pointer (PEB/user32 internal layout), `WriteProcessMemory` to overwrite an entry with a shellcode address, window-message trigger (`SendMessage`/`PostMessage`), win32k USER32 callback dispatch.
- **Implementation / OPSEC notes:**
  - Message-triggered; no remote thread/APC.
  - Older GUI-targeting technique; structure/offset dependent and works only on GUI processes that exercise the hijacked callback.
  - Detection: cross-process writes to callback-table regions, anomalous win32k callback target addresses, GUI-triggered execution from non-module memory.
- **References:** [3xpl01tc0d3r/ProcessInjection](https://github.com/3xpl01tc0d3r/ProcessInjection), [FinFisher exposed — Microsoft](https://www.microsoft.com/en-us/security/blog/2018/03/01/finfisher-exposed-a-researchers-tale-of-defeating-traps-tricks-and-complex-virtual-machines/), [DDM Use Case — taxonomy](https://medium.com/@vanvleet/ddm-use-case-what-att-ck-gets-wrong-about-process-injection-7c15b6764bfe)

## 14. Control-flow hijacking via data pointers
- **Mechanism:** Overwrite a writable function pointer ("data pointer") in the target with a shellcode/stub address instead of creating a thread. The PoC targets a KnownDll pointer whose address is identical across processes: `combase.dll!__guard_check_icall_fptr` (CFG indirect-call check). A PIC stub + shellcode is written into the target; overwriting the pointer makes normal indirect-call checking invoke the stub, which restores the pointer and spawns the payload in a new thread to avoid repeated callbacks/hangs.
- **Key primitives:** KnownDll fixed base addresses, CFG internals (`__guard_check_icall_fptr`), Binary Ninja LLIL pattern scan or egghunt for the pointer inside an exported COM proxy stub (`NdrProxyForwardingFunction13`), `WriteProcessMemory`, `VirtualProtectEx`, trigger through normal call activity.
- **Implementation / OPSEC notes:**
  - Shellcode-based control-flow transfer; trigger is a legitimate indirect/COM-proxy call path, not COM object registration.
  - **COM caveat:** if you want zero COM/indirect-call dependency, skip this one; it relies on the process exercising that CFG pointer via COM proxy code.
  - Detection: CFG pointer tampering, writes to writable KnownDll sections, anomalous indirect-call targets and pointer-restore behavior.
- **References:** [Control Flow Hijacking via Data Pointers](https://www.legacyy.xyz/defenseevasion/windows/2025/04/16/control-flow-hijacking-via-data-pointers.html)

## 15. Module Stomping
- **Mechanism:** Ensure a legitimate DLL is loaded in the target (or use one already loaded), overwrite its executable `.text` section with shellcode, then execute from there (remote thread, APC, function pointer). Thread start addresses/call stacks resolve into a legitimate module instead of private executable memory. "Advanced" variants restore the module's original bytes during sleep.
- **Key primitives:** `LoadLibrary`/`LoadLibraryEx(..., DONT_RESOLVE_DLL_REFERENCES)` into target if needed, `VirtualProtect`/`NtProtectVirtualMemory`, `WriteProcessMemory`/`NtWriteVirtualMemory` into `.text`, execution via `CreateRemoteThread`/`NtCreateThreadEx` or APC; advanced: backup/restore bytes, `NtContinue` APC chains.
- **Implementation / OPSEC notes:**
  - Running-process shellcode injection that avoids allocating new executable private memory; common C2 loader option for shellcode.
  - Needs a host DLL with enough `.text` space; avoid CFG-protected/actively-used code or choose a rarely-called region (code cave).
  - Primary IOC: disk-vs-memory section mismatch (PE-sieve/Moneta). Restored variants still leave copy-on-write/shared-working-set artifacts (`SharedOriginal`).
- **References:** [dtsec.us — Module Stomping](https://dtsec.us/2023-11-04-ModuleStompin/), [Hiding Malicious Code with Module Stomping](https://www.f-secure.com/en/articles), [WithSecureLabs/ModuleStomping](https://github.com/WithSecureLabs/ModuleStomping), [Improving the Stealthiness of Memory Injection Techniques](https://naksyn.com/edr%20evasion/2023/06/01/improving-the-stealthiness-of-memory-injections.html)

## 16. Module Shifting
- **Mechanism:** Stealthier module-stomping variant: write shellcode into a carefully chosen host DLL section, execute it, then restore the original bytes and permissions to remove post-execution "modified code" artifacts. Requires functionally independent shellcode (e.g. a stager that loads the real payload elsewhere) so the stomped region can be reverted.
- **Key primitives:** DLL section selection, `VirtualProtect`, shellcode write, execution via thread/APC/function pointer, original-byte backup + restore + permission restore.
- **Implementation / OPSEC notes:**
  - Defeats post-facto disk-vs-memory scanners (Moneta/PE-sieve) but not runtime behavioral telemetry or memory-manager copy-on-write artifacts.
  - Original PoC used a Python `ctypes` loader (optionally Pyramid) to minimize custom PE-loader fingerprinting.
  - Targets running PIDs; shellcode execution trigger can be combined with the other techniques (remote thread, APC, hijack).
- **References:** [Improving the Stealthiness of Memory Injection Techniques](https://naksyn.com/edr%20evasion/2023/06/01/improving-the-stealthiness-of-memory-injections.html), [naksyn/ModuleShifting](https://github.com/naksyn/ModuleShifting)

## 17. Module Overloading / DLL Hollowing (shellcode payload)
- **Mechanism:** Map an image section of a legitimate DLL into the running target with `NtCreateSection(SEC_IMAGE)` + `NtMapViewOfSection` (no normal `LoadLibrary` side effects), overwrite the mapped image with shellcode, and execute from image-backed memory (remote thread/APC). The related "DLL hollowing" variant loads a legit DLL and overwrites its entry point with shellcode before triggering it.
- **Key primitives:** `NtCreateSection(SEC_IMAGE)`, `NtMapViewOfSection`, `NtProtectVirtualMemory`, `NtWriteVirtualMemory`/`WriteProcessMemory`, `NtCreateThreadEx`/`CreateRemoteThread` or APC; optional unwind registration (`RtlAddFunctionTable`) for call-stack legitimacy.
- **Implementation / OPSEC notes:**
  - Shellcode is backed by an image-looking mapping rather than private RWX; useful for C2 shellcode when you want module-attributed memory.
  - Map/create the section from the injector side and map the view into the target; some loaders use `LoadLibrary` + section overwrite (hollowing).
  - Detection: modules/views not in PEB loader list or mismatched sections, modified image pages, unusual thread starts in image memory.
- **References:** [DLL Hollowing: A Deep Dive into a Stealthier Memory Allocation Variant](https://www.secforce.com/blog/dll-hollowing-a-deep-dive-into-a-stealthier-memory-allocation-variant/), [Burrowing a Hollow in a DLL to Hide](https://trustedsec.com/blog/burrowing-a-hollow-in-a-dll-to-hide), [Shellcode Loaders: Advanced Execution & Evasion Tradecraft](https://0xdbgman.github.io/posts/shellcode-loaders-the-art-of-execution/)

## 18. DLL `.text` overwrite (image-backed code cave)
- **Mechanism:** Overwrite bytes inside the `.text` section of an already-loaded DLL in the running target (e.g. `msvcp_win.dll`) so a remote thread start address lies in a `MEM_IMAGE` RX region instead of private executable memory. Scan loaded modules for a safe `.text` patch region that can be overwritten without crashing the target, write shellcode (after protection change), restore RX, and execute with `CreateRemoteThread`.
- **Key primitives:** module enumeration + `VirtualQueryEx`, `VirtualProtectEx`, `WriteProcessMemory`, `VirtualProtectEx` restore, `CreateRemoteThread`.
- **Implementation / OPSEC notes:**
  - Targets `Get-InjectedThread`-style heuristics that flag thread starts in private executable memory.
  - Trade-off: patched image pages become private/modified and are detectable as modified code (`Moneta`).
  - Needs a tested/rarely-used `.text` area with enough space; keep patch small or split shellcode into a stager elsewhere.
- **References:** [Alternative Process Injection](https://www.netero1010-securitylab.com/evasion/alternative-process-injection)

## 19. Mockingjay (remote RWX-section shellcode)
- **Mechanism:** Use a legitimate DLL in the target that already has a default RWX PE section. Write shellcode into that existing RWX section (no `VirtualAllocEx`/`VirtualProtect`), and let normal control flow / existing execution in the target run it. The original PoC demonstrates both self-injection and a remote variant into a child process (`ssh.exe`) that loads a DLL with a large RWX section (e.g. `msys-2.0.dll`).
- **Key primitives:** find/load a DLL with an RWX section, `OpenProcess` + `WriteProcessMemory` into the RWX section, optional `LoadLibraryW`/process targeting, normal control-flow trigger (or thread start); Hell's Gate syscall-stub reconstruction from clean on-disk ntdll for hook evasion.
- **Implementation / OPSEC notes:**
  - Only the **remote** variant is in scope: it requires an already-running target that has loaded a suitable RWX-section DLL; the self-injection variant is local and excluded.
  - Avoids allocation/protection changes and (in the original) remote thread creation; detection is based on writes into executable module sections and anomalous execution from them.
  - "Process Stomping" (suspended EXE `CREATE_SUSPENDED` + section overwrite + context hijack) is **excluded** as creation-time; this entry is the running-process `Mockingjay` path.
- **References:** [Process Mockingjay: Echoing RWX In Userland](https://www.securityjoes.com/post/process-mockingjay-echoing-rwx-in-userland-to-achieve-code-execution), [Mockingjay revisited — process stomping and sRDI](https://naksyn.com/edr%20evasion/2023/11/18/mockingjay-revisited-process-stomping-srdi-beacon.html)

---

## Compatible shellcode payload packaging / helpers

These are **not** separate remote-injection triggers; they plug into the techniques above:

- **sRDI** — convert a DLL into PIC shellcode carrying an embedded reflective loader; then inject via any entry in this list (remote thread, section mapping, APC, etc.). Canonical C2 shellcode packaging. [monoxgas/sRDI](https://github.com/monoxgas/sRDI), [Long Live the Shellcode](https://gatari.dev/posts/long-live-the-shellcode/), [memN0ps/venom-rs](https://github.com/memN0ps/venom-rs)
- **Direct / indirect syscalls, API hashing, PEB export walking, unhooking** — change what user-mode hooks/ETW see around the same injection operations. [Process injection in 2023](https://vanmieghem.io/process-injection-evading-edr-in-2023/), [0xdbgman EDR Tradecraft](https://0xdbgman.github.io/posts/edr-internals-research-and-bypass/)
- **Encrypted / chunked staging, RW→RX, handle-rights minimization, sleep masking** — orthogonal loader layers for C2 operations.
- **Primitive Injection** — minimal-rights (`PROCESS_CREATE_THREAD` + `PROCESS_QUERY_LIMITED_INFORMATION`) function-oriented remote read/write/allocate via `NtCreateThreadEx`/APC calls; useful as a staging helper when VM rights are denied, not a standalone shellcode trigger. [Primitive Injection](https://trickster0.github.io/posts/Primitive-Injection/)

---

## Deliberately excluded

Excluded because they are **not shellcode-into-a-running-process** (or violate the other filters):

- **Creation-time / suspended-process injection:** Early Bird APC, Early Cryo Bird, Early Cascade, Entry-point injection, Process Overwriting, Process Stomping, Early-stage TLS injection.
- **Process image tampering / file planting:** Process Hollowing, Process Doppelganging, Process Herpaderping, Process Ghosting, Phantom DLL Hollowing, Ghostly Hollowing/Reflective PE Loader, Process cloning/Dirty Vanity, Process Snapshotting.
- **Parameter/PEB process-creation tricks:** Process Parameter Poisoning (P3), LdrShuffle, PhantomCtx (Activation Context), COMouflage (COM DLL surrogate).
- **DLL / PE loaders rather than raw shellcode injection:** classic remote DLL injection (`LoadLibrary`), Reflective DLL Injection, manual mapping / `MemoryModule`, `LdrLibraryEx`, `IronPE`. (sRDI is noted above as shellcode packaging.)
- **Non-shellcode execution-only primitives:** Context-only / CONTEXT attack surface, T(ROP)H (calls `LoadLibraryA` for a DLL), Phantom Call as pure API-call variant, Early Exception Handling, RPC Proxy-only execution (folded into Thread Name-Calling notes).
- **COM / .NET / CLR:** any CLR hosting, managed-code injection, .NET reflective assembly loading, COM registration/surrogate injection, Activation Context hijacking.
- **Local-only or non-injection:** VectoredOverloading, callback-based local execution (`AlternativeShellcodeExec`), Cordyceps EXE backdooring, DLL Jmping, sleep obfuscation (Ekko/Foliage/Gargoyle), AMSI/ETW patching, DLL sideloading/hijacking, ListPlanting (callback-based, not shellcode injection), kernel-mode driver injection.

## Primary notebook meta-references

- [DDM Use Case: What ATT&CK Gets Wrong about Process Injection](https://medium.com/@vanvleet/ddm-use-case-what-att-ck-gets-wrong-about-process-injection-7c15b6764bfe) — operation-chain taxonomy.
- [3xpl01tc0d3r/ProcessInjection](https://github.com/3xpl01tc0d3r/ProcessInjection) — C# implementations of remote thread, APC, hollowing, KernelCallbackTable, D/Invoke, direct/indirect syscalls.
- [Offensive-Panda/ProcessInjectionTechniques](https://github.com/Offensive-Panda/ProcessInjectionTechniques) — broad injection PoC series.
- [0xdbgman — EDR Tradecraft / Shellcode Loaders](https://0xdbgman.github.io/posts/edr-internals-research-and-bypass/) — detection surfaces and loader tradecraft.
- [Hunting In Memory](https://www.elastic.co/security-labs/hunting-memory) — memory/thread artifacts across these techniques.
