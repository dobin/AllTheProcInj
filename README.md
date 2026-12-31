# AllTheProcInj

A lab for implementing and testing Windows remote process injection techniques
described in [`remote-process-injection.md`](remote-process-injection.md).

Each technique lives in [`techniques/`](techniques/) as a small, self-contained
MinGW-w64 C program:

```
techniques/<N>_<name>/
  main.c
  Makefile
  README.md
```

By default an injector spawns its own benign victim, injects a test payload
(`print_message`, `create_temp_file`, or `exit_error`), verifies execution, and
cleans up. Use `--pid PID` to target an already-running process.

[Results vs MDE](results/run-20261231-124323/summary.md)


## Technique gathering

All the techniques have been gathered from AI agent via [archeotech.r00ted.ch](https://archeotech.r00ted.ch/) which provides access to [AwesomeMalDevLinks](https://github.com/dobin/AwesomeMalDevLinks). 

The LLM has written its own implementation of each. 

DeepSeek Flash V4.1 1214. 


## Build and test

```sh
cd techniques/1_classic
make                 # builds app.exe
make test            # runs the embedded payloads on the Windows VM via exec.sh
```

`exec.sh` uploads `app.exe` to a Windows host (`WIN`, default
`hacker@windev.lan`) and runs it through `run.ps1`.

## Detection testing

`run_mde_tests.py` submits each built technique to Detonator/MDE and saves the
alerts and execution results under `results/`.

```sh
python3 run_mde_tests.py --list
python3 run_mde_tests.py        # all techniques
```

See [`AGENT.md`](AGENT.md) for full conventions and the CLI contract.
