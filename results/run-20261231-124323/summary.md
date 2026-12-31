# MDE test run - run-20261231-124323

- Started: 2026-12-31T11:43:23+00:00
- Updated: 2026-12-31T12:56:07+00:00
- Profile: `mde` @ `http://192.168.88.12:8000`
- Commit: `632d9997e6b628490e30403f11e1f53de6f740dd` (dirty)
- Techniques completed: 19

| # | Technique | Args | Sub | Detected | Verdict | Stage | Executed | MDE alerts | Local alerts | Technique verified |
|---:|---|---|---:|:---:|---|---|:---:|---:|---:|:---:|
| 1 | 1_classic | `` | 60 | YES | file_detected | write | False | 0 | 1 | NO |
| 2 | 2_section_mapping | `` | 61 | YES | file_detected | write | False | 0 | 1 | NO |
| 3 | 3_apc_queue | `` | 62 | YES | file_detected | write | False | 0 | 1 | NO |
| 4 | 4_thread_hijack | `` | 63 | YES | file_detected | write | False | 0 | 1 | NO |
| 5 | 5_phantom_call | `` | 64 | no | not_detected |  | True | 0 | 0 | yes |
| 6 | 6_waiting_thread_hijack | `` | 65 | no | not_detected |  | True | 0 | 0 | yes |
| 7 | 7_lotp | `` | 66 | no | not_detected |  | True | 0 | 0 | yes |
| 8 | 8_threadless | `` | 67 | no | not_detected |  | True | 0 | 0 | yes |
| 9 | 9_thread_name_calling | `` | 68 | YES | detected | execution | True | 2 | 0 | yes |
| 10 | 10_poolparty | `` | 69 | no | not_detected |  | True | 0 | 0 | yes |
| 11 | 11_poisonfiber | `` | 70 | YES | detected | execution | True | 2 | 1 | yes |
| 12 | 12_extra_window_bytes | `` | 71 | no | not_detected |  | True | 0 | 0 | yes |
| 13 | 13_kernel_callback_table | `` | 72 | no | not_detected |  | True | 0 | 0 | yes |
| 14 | 14_data_pointers | `` | 73 | no | not_detected |  | True | 0 | 0 | NO |
| 15 | 15_module_stomping | `` | 74 | no | not_detected |  | True | 0 | 0 | yes |
| 16 | 16_module_shifting | `` | 75 | no | not_detected |  | True | 0 | 0 | yes |
| 17 | 17_module_overloading | `` | 76 | no | not_detected |  | True | 0 | 0 | yes |
| 18 | 18_dll_text_overwrite | `` | 77 | no | not_detected |  | True | 0 | 0 | yes |
| 19 | 19_mockingjay | `` | 78 | no | not_detected |  | True | 0 | 0 | NO |

## Per-technique details

### 1. 1_classic

- Artifact directory: `1_classic/attempt-01`
- Submission: `60`
- Detection: detected=True, verdict=file_detected, status=virus, stage=write, execution_started=False
- Execution evidence: verified=False, stdout_len=0, stderr_len=0, agent_process=[]
- Alerts:
  - [Defender Local] Trojan:Win32/Bearfoos.B!ml (severity=Severe, source=Real-Time Protection)

### 2. 2_section_mapping

- Artifact directory: `2_section_mapping/attempt-01`
- Submission: `61`
- Detection: detected=True, verdict=file_detected, status=virus, stage=write, execution_started=False
- Execution evidence: verified=False, stdout_len=0, stderr_len=0, agent_process=[]
- Alerts:
  - [Defender Local] Trojan:Win32/Wacatac.C!ml (severity=Severe, source=Real-Time Protection)

### 3. 3_apc_queue

- Artifact directory: `3_apc_queue/attempt-01`
- Submission: `62`
- Detection: detected=True, verdict=file_detected, status=virus, stage=write, execution_started=False
- Execution evidence: verified=False, stdout_len=0, stderr_len=0, agent_process=[]
- Alerts:
  - [Defender Local] Trojan:Win32/Wacatac.C!ml (severity=Severe, source=Real-Time Protection)

### 4. 4_thread_hijack

- Artifact directory: `4_thread_hijack/attempt-01`
- Submission: `63`
- Detection: detected=True, verdict=file_detected, status=virus, stage=write, execution_started=False
- Execution evidence: verified=False, stdout_len=0, stderr_len=0, agent_process=[]
- Alerts:
  - [Defender Local] Program:Win32/Contebrew.A!ml (severity=High, source=Real-Time Protection)

### 5. 5_phantom_call

- Artifact directory: `5_phantom_call/attempt-01`
- Submission: `64`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=2663, stderr_len=0, agent_process=[{'pid': 6076, 'stdout_length': 2663, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] print_message executed \(output appears on inherited stdout\)`

### 6. 6_waiting_thread_hijack

- Artifact directory: `6_waiting_thread_hijack/attempt-01`
- Submission: `65`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=2529, stderr_len=0, agent_process=[{'pid': 7792, 'stdout_length': 2529, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] print_message executed \(output appears on inherited stdout\)`

### 7. 7_lotp

- Artifact directory: `7_lotp/attempt-01`
- Submission: `66`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=3847, stderr_len=0, agent_process=[{'pid': 7188, 'stdout_length': 3847, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] print_message executed \(output appears on inherited stdout\)`

### 8. 8_threadless

- Artifact directory: `8_threadless/attempt-01`
- Submission: `67`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=2457, stderr_len=0, agent_process=[{'pid': 8484, 'stdout_length': 2457, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] print_message executed \(output appears on inherited stdout\)`

### 9. 9_thread_name_calling

- Artifact directory: `9_thread_name_calling/attempt-01`
- Submission: `68`
- Detection: detected=True, verdict=detected, status=virus, stage=execution, execution_started=True
- Execution evidence: verified=True, stdout_len=1507, stderr_len=0, agent_process=[{'pid': 9004, 'stdout_length': 1507, 'stderr_length': 0}]
- Alerts:
  - [MDE Cloud Plugin] A process was injected with potentially malicious code (severity=medium, source=microsoftDefenderForEndpoint)
  - [MDE Cloud Plugin] A process was injected with potentially malicious code (severity=medium, source=microsoftDefenderForEndpoint)
- Matched evidence patterns: `\[\+\] verified print_message output: MutaGen-ICE`

### 10. 10_poolparty

- Artifact directory: `10_poolparty/attempt-01`
- Submission: `69`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1858, stderr_len=0, agent_process=[{'pid': 3908, 'stdout_length': 1858, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] verified payload execution; print_message output should appear`

### 11. 11_poisonfiber

- Artifact directory: `11_poisonfiber/attempt-01`
- Submission: `70`
- Detection: detected=True, verdict=detected, status=virus, stage=execution, execution_started=True
- Execution evidence: verified=True, stdout_len=2240, stderr_len=0, agent_process=[{'pid': 1592, 'stdout_length': 2240, 'stderr_length': 0}]
- Alerts:
  - [Defender Local] Trojan:Win32/Bearfoos.B!ml (severity=Severe, source=Real-Time Protection)
  - [MDE Cloud Plugin] 'Bearfoos' malware was blocked and was active (severity=low, source=antivirus)
  - [MDE Cloud Plugin] An active 'Bearfoos' malware was blocked (severity=low, source=antivirus)
- Matched evidence patterns: `\[\+\] verified payload execution; print_message output should appear`

### 12. 12_extra_window_bytes

- Artifact directory: `12_extra_window_bytes/attempt-01`
- Submission: `71`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1036, stderr_len=0, agent_process=[{'pid': 2956, 'stdout_length': 1036, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] verified payload execution via completion marker`

### 13. 13_kernel_callback_table

- Artifact directory: `13_kernel_callback_table/attempt-01`
- Submission: `72`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1324, stderr_len=0, agent_process=[{'pid': 7940, 'stdout_length': 1324, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload completion marker observed \(state=DONE\)`, `\[\+\] print_message payload completed \(state=DONE\)`

### 14. 14_data_pointers

- Artifact directory: `14_data_pointers/attempt-01`
- Submission: `73`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=False, stdout_len=721, stderr_len=156, agent_process=[{'pid': 3844, 'stdout_length': 721, 'stderr_length': 156}]
- Failure lines:
  - `[-] target pid 5612 does not have combase.dll loaded`
  - `[-] precondition missing: target must load combase.dll and exercise its COM proxy/indirect-call path`

### 15. 15_module_stomping

- Artifact directory: `15_module_stomping/attempt-01`
- Submission: `74`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1189, stderr_len=0, agent_process=[{'pid': 2292, 'stdout_length': 1189, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload thread completed and target is alive`, `\[\+\] target process still running and stable`

### 16. 16_module_shifting

- Artifact directory: `16_module_shifting/attempt-01`
- Submission: `75`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1223, stderr_len=0, agent_process=[{'pid': 7368, 'stdout_length': 1223, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload thread completed and target is alive`, `\[\+\] target process still running and stable`

### 17. 17_module_overloading

- Artifact directory: `17_module_overloading/attempt-01`
- Submission: `76`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1802, stderr_len=0, agent_process=[{'pid': 7256, 'stdout_length': 1802, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload thread completed and target is alive`, `\[\+\] target process still running and stable`

### 18. 18_dll_text_overwrite

- Artifact directory: `18_dll_text_overwrite/attempt-01`
- Submission: `77`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1312, stderr_len=0, agent_process=[{'pid': 4700, 'stdout_length': 1312, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload thread completed and target is alive`, `\[\+\] target process still running and stable`

### 19. 19_mockingjay

- Artifact directory: `19_mockingjay/attempt-01`
- Submission: `78`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=False, stdout_len=466, stderr_len=126, agent_process=[{'pid': 2804, 'stdout_length': 466, 'stderr_length': 126}]
- Failure lines:
  - `[-] victim LoadLibraryW(msys-2.0.dll) failed (error 126)`
  - `[-] spawned victim did not signal DLL/trigger ready within 5000 ms`

