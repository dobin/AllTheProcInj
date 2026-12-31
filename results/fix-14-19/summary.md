# MDE test run - fix-14-19

- Started: 2026-12-31T13:33:37+00:00
- Updated: 2026-12-31T13:41:33+00:00
- Profile: `mde` @ `http://192.168.88.12:8000`
- Commit: `ff4e7a4e59798fc482d239ad7ea5c7b16d77c8e6` (dirty)
- Techniques completed: 2

| # | Technique | Args | Sub | Detected | Verdict | Stage | Executed | MDE alerts | Local alerts | Technique verified |
|---:|---|---|---:|:---:|---|---|:---:|---:|---:|:---:|
| 14 | 14_data_pointers | `` | 79 | no | not_detected |  | True | 0 | 0 | yes |
| 19 | 19_mockingjay | `` | 80 | no | not_detected |  | True | 0 | 0 | yes |

## Per-technique details

### 14. 14_data_pointers

- Artifact directory: `14_data_pointers/attempt-01`
- Submission: `79`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=1886, stderr_len=0, agent_process=[{'pid': 1660, 'stdout_length': 1886, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] payload completion marker observed \(state=DONE\)`, `\[\+\] print_message payload completed \(state=DONE\)`

### 19. 19_mockingjay

- Artifact directory: `19_mockingjay/attempt-01`
- Submission: `80`
- Detection: detected=False, verdict=not_detected, status=ok, stage=None, execution_started=True
- Execution evidence: verified=True, stdout_len=2076, stderr_len=0, agent_process=[{'pid': 7416, 'stdout_length': 2076, 'stderr_length': 0}]
- Matched evidence patterns: `\[\+\] completion marker incremented`, `\[\+\] print_message payload completed`

