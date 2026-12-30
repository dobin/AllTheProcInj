#!/usr/bin/env bash
set -euo pipefail

WIN="${WIN:-hacker@windev.lan}"
BUILD="${BUILD:?set BUILD to the local path of app.exe}"
TIMEOUT="${TIMEOUT:-30}"
ARGS="${ARGS:-}"

# Upload the executable expected by C:\lab\run.ps1
scp -q "$BUILD" "$WIN:C:/lab/in/app.exe"

# Run the stored runner on windev.lan. It clears C:\lab\out, runs app.exe,
# and prints exitcode, stdout, and stderr (ERR: prefix) or TIMEOUT.
remote_cmd="powershell -NoProfile -ExecutionPolicy Bypass -File C:\\lab\\run.ps1 -Exe C:\\lab\\in\\app.exe -TimeoutSec ${TIMEOUT}"
if [ -n "$ARGS" ]; then
    remote_cmd="${remote_cmd} -Args \"${ARGS}\""
fi
ssh "$WIN" "$remote_cmd"

# Pull stdout.txt / stderr.txt collected by run.ps1
mkdir -p ./out
if command -v rsync >/dev/null 2>&1 && rsync -az "$WIN:C:/lab/out/" ./out/ 2>/dev/null; then
    :
else
    scp -q -r "$WIN:C:/lab/out/." ./out/
fi
