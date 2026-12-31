#!/usr/bin/env python3
"""Run every procinj technique through Detonator/MDE and archive the results.

The script submits each technique's built ``app.exe`` (default arguments =
self-spawned victim with the embedded ``print_message`` payload) to the
Detonator API via ``detonatecmd.py``, one technique after another, waits for
the MDE cloud absorber, then downloads the full submission record and saves
both the detection result and execution evidence (captured stdout/stderr,
agent logs, server logs, alerts, raw JSON).

Configuration is loaded from the Mutagen-ICE ``.env`` file by default:

    DETONATE_CMD=/home/dobin/repos/detonatecmd.py
    DETONATOR_URL=http://192.168.88.12:8000
    DETONATOR_PROFILE=mde

Environment variables override the file; command-line options override both.

Examples:
    python3 run_mde_tests.py                     # all techniques, 1..19
    python3 run_mde_tests.py 1 3 12              # selected techniques
    python3 run_mde_tests.py --list
    python3 run_mde_tests.py 1 --dry-run
    python3 run_mde_tests.py --build --runtime 30
    python3 run_mde_tests.py --extra-args "--payload create_temp_file"

Output layout (under ``results/run-YYYYmmdd-HHMMSS/``):

    batch.json                       batch metadata / resolved config
    summary.json / summary.md / summary.csv
    results.jsonl                    one normalized result per technique
    alerts.jsonl                     every alert with technique/submission info
    <N_name>/
      app.exe                        copy of the submitted binary
      result.json                    normalized final result
      attempt-01/
        command.json                 exact detonatecmd invocation (redacted)
        oracle_stdout.txt            raw detonatecmd stdout
        oracle_stderr.txt            detonatecmd progress/log output
        oracle_result.json           DetonatorAgent-compatible JSON result
        submission.json              full GET /api/submissions/<id> response
        process_output_raw.txt       raw submission.process_output field
        process_stdout.txt           decoded app.exe stdout
        process_stderr.txt           decoded app.exe stderr
        alerts.json                  normalized alerts
        alerts/000-<id>.json         individual alerts (including raw data)
        server_logs.txt / agent_logs.txt / rededr_events.txt / rededr_logs.txt

The script is sequential by design. It validates the Detonator profile before
starting, retries transient submission failures, handles timeouts without
losing partial artefacts, and rewrites the summaries after each technique so
an interrupted batch still leaves usable results.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

REPO_ROOT = Path(__file__).resolve().parent
TECHNIQUES_DIR = REPO_ROOT / "techniques"
DEFAULT_ENV_FILE = Path("/home/dobin/repos/Mutagen-ICE/.env")
DEFAULT_DETONATE_CMD = "/home/dobin/repos/detonatecmd.py"
DEFAULT_DETONATOR_URL = "http://192.168.88.12:8000"
DEFAULT_PROFILE = "mde"
DEFAULT_RUNTIME = 30
DEFAULT_TIMEOUT = 1200
DEFAULT_ATTEMPTS = 2
DEFAULT_RETRY_DELAY = 15
DEFAULT_SUBMISSION_POLL_TIMEOUT = 300
DEFAULT_PROJECT = "procinj"

# Per-technique expected execution evidence (matched against app.exe stdout).
# Every default run uses the embedded print_message payload against a
# self-spawned victim (technique 12 targets explorer.exe instead).
EVIDENCE_PATTERNS: dict[str, list[str]] = {
    "1_classic": [r"\[\+\] verified print_message output: MutaGen-ICE"],
    "2_section_mapping": [r"\[\+\] verified print_message output: MutaGen-ICE"],
    "3_apc_queue": [r"\[\+\] verified print_message output: MutaGen-ICE"],
    "4_thread_hijack": [r"\[\+\] print_message executed \(output appears on inherited stdout\)"],
    "5_phantom_call": [r"\[\+\] print_message executed \(output appears on inherited stdout\)"],
    "6_waiting_thread_hijack": [r"\[\+\] print_message executed \(output appears on inherited stdout\)"],
    "7_lotp": [r"\[\+\] print_message executed \(output appears on inherited stdout\)"],
    "8_threadless": [r"\[\+\] print_message executed \(output appears on inherited stdout\)"],
    "9_thread_name_calling": [r"\[\+\] verified print_message output: MutaGen-ICE"],
    "10_poolparty": [r"\[\+\] verified payload execution; print_message output should appear"],
    "11_poisonfiber": [r"\[\+\] verified payload execution; print_message output should appear"],
    "12_extra_window_bytes": [r"\[\+\] verified payload execution via completion marker"],
    "13_kernel_callback_table": [
        r"\[\+\] payload completion marker observed \(state=DONE\)",
        r"\[\+\] print_message payload completed \(state=DONE\)",
    ],
    "14_data_pointers": [
        r"\[\+\] payload completion marker observed \(state=DONE\)",
        r"\[\+\] print_message payload completed \(state=DONE\)",
    ],
    "15_module_stomping": [
        r"\[\+\] payload thread completed and target is alive",
        r"\[\+\] target process still running and stable",
    ],
    "16_module_shifting": [
        r"\[\+\] payload thread completed and target is alive",
        r"\[\+\] target process still running and stable",
    ],
    "17_module_overloading": [
        r"\[\+\] payload thread completed and target is alive",
        r"\[\+\] target process still running and stable",
    ],
    "18_dll_text_overwrite": [
        r"\[\+\] payload thread completed and target is alive",
        r"\[\+\] target process still running and stable",
    ],
    "19_mockingjay": [
        r"\[\+\] completion marker incremented",
        r"\[\+\] print_message payload completed",
    ],
}

PAYLOAD_EVIDENCE_PATTERNS: dict[str, list[str]] = {
    "print_message": [],  # filled from EVIDENCE_PATTERNS per technique
    "create_temp_file": [r"\[\+\] verified temp file created:"],
    "exit_error": [
        r"\[\+\] verified target terminated .*exit code 42",
        r"\[\+\] target process exited, exit code=42",
    ],
}

ALERT_POSITIVE_VERDICTS = {"detected", "file_detected"}


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", errors="replace")
    os.replace(tmp, path)


def write_json_atomic(path: Path, obj: Any) -> None:
    write_text_atomic(
        path,
        json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n",
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sanitize_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "alert"


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file (quotes, export, inline comments)."""
    env: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return env
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if value and value[0] in ("'", '"'):
            quote = value[0]
            chars: list[str] = []
            escaped = False
            for ch in value[1:]:
                if escaped:
                    chars.append(ch)
                    escaped = False
                elif ch == "\\" and quote == '"':
                    escaped = True
                elif ch == quote:
                    break
                else:
                    chars.append(ch)
            value = "".join(chars)
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
        env[key] = value
    return env


def last_json_object(text: str) -> Optional[dict]:
    dec = json.JSONDecoder()
    found: Optional[dict] = None
    i = text.find("{")
    while i != -1:
        try:
            obj, end = dec.raw_decode(text, i)
            if isinstance(obj, dict):
                found = obj
            i = text.find("{", end)
        except ValueError:
            i = text.find("{", i + 1)
    return found


def git_metadata() -> dict[str, Any]:
    def git(*args: str) -> str:
        try:
            r = subprocess.run(
                ["git", *args],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=10,
            )
            return r.stdout.strip() if r.returncode == 0 else ""
        except Exception:
            return ""

    return {
        "commit": git("rev-parse", "HEAD"),
        "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(git("status", "--porcelain")),
    }


# ---------------------------------------------------------------------------
# HTTP helpers (Detonator API)
# ---------------------------------------------------------------------------


def api_request(
    base_url: str,
    path: str,
    adminpassword: str = "",
    timeout: float = 30.0,
    method: str = "GET",
) -> tuple[int, bytes]:
    url = base_url.rstrip("/") + path
    headers = {}
    if adminpassword:
        headers["Authorization"] = f"Bearer {adminpassword}"
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def api_get_json(
    base_url: str,
    path: str,
    adminpassword: str = "",
    timeout: float = 30.0,
    retries: int = 3,
) -> Any:
    last_err: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            status, body = api_request(base_url, path, adminpassword, timeout)
            if status == 200:
                return json.loads(body.decode("utf-8", errors="replace"))
            last_err = RuntimeError(f"HTTP {status}: {body[:300]!r}")
        except Exception as e:  # noqa: BLE001 - retried below
            last_err = e
        if attempt < retries:
            time.sleep(2 * attempt)
    raise RuntimeError(f"GET {path} failed: {last_err}")


# ---------------------------------------------------------------------------
# Technique discovery / building
# ---------------------------------------------------------------------------


def discover_techniques() -> list[dict[str, Any]]:
    found = []
    if not TECHNIQUES_DIR.is_dir():
        return found
    for entry in TECHNIQUES_DIR.iterdir():
        if not entry.is_dir():
            continue
        m = re.match(r"^(\d+)_(.+)$", entry.name)
        if not m:
            continue
        found.append(
            {
                "id": int(m.group(1)),
                "name": entry.name,
                "short_name": m.group(2),
                "dir": entry,
                "exe": entry / "app.exe",
            }
        )
    found.sort(key=lambda t: t["id"])
    return found


def select_techniques(all_techs: list[dict[str, Any]], selectors: list[str]) -> list[dict[str, Any]]:
    if not selectors:
        return list(all_techs)
    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for selector in selectors:
        raw = selector.strip()
        if not raw:
            continue
        if raw.lower() in ("all", "*"):
            for t in all_techs:
                if t["name"] not in seen:
                    selected.append(t)
                    seen.add(t["name"])
            continue
        # Comma-separated selectors are convenient: "1,3,12".
        for part in [p.strip() for p in raw.split(",") if p.strip()]:
            matches = []
            p_path = Path(part)
            if p_path.exists():
                p_name = p_path.resolve().name
                matches = [t for t in all_techs if t["name"] == p_name]
            else:
                for t in all_techs:
                    if (
                        part == str(t["id"])
                        or part.lower() == t["name"].lower()
                        or part.lower() == t["short_name"].lower()
                        or part.lower() == f"{t['id']}_{t['short_name']}".lower()
                        or part.zfill(2) == f"{t['id']:02d}"
                    ):
                        matches.append(t)
                        break
            if not matches:
                raise SystemExit(f"Unknown technique selector: {part!r}")
            for t in matches:
                if t["name"] not in seen:
                    selected.append(t)
                    seen.add(t["name"])
    selected.sort(key=lambda t: t["id"])
    return selected


def build_technique(t: dict[str, Any], log_path: Path) -> tuple[bool, str]:
    try:
        r = subprocess.run(
            ["make"],
            cwd=str(t["dir"]),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
    except Exception as e:  # noqa: BLE001
        log_path.write_text(f"build failed to start: {e}\n", encoding="utf-8")
        return False, f"build failed to start: {e}"
    log_path.write_text(
        f"$ make\n--- stdout ---\n{r.stdout}\n--- stderr ---\n{r.stderr}\n",
        encoding="utf-8",
    )
    if r.returncode != 0:
        return False, f"make exited {r.returncode}"
    if not t["exe"].is_file():
        return False, f"make succeeded but {t['exe']} is missing"
    return True, "ok"


# ---------------------------------------------------------------------------
# Detonate command execution
# ---------------------------------------------------------------------------


def run_subprocess_with_timeout(
    cmd: list[str], timeout: int, cwd: Path
) -> tuple[int, str, str, bool]:
    """Run cmd in its own process group so timeouts cleanly kill detonatecmd."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, 15)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
    except KeyboardInterrupt:
        try:
            os.killpg(proc.pid, 15)
        except ProcessLookupError:
            pass
        try:
            proc.communicate(timeout=5)
        except Exception:
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
        raise
    return proc.returncode if proc.returncode is not None else -1, stdout, stderr, timed_out


def build_detonate_command(
    cfg: dict[str, Any], exe_path: Path, exec_arguments: str, comment: str, submission_comment: str
) -> tuple[list[str], list[str]]:
    python = cfg["python"]
    cmd = [
        python,
        cfg["detonate_cmd"],
        "--url",
        cfg["url"],
        "--profile",
        cfg["profile"],
        "--runtime",
        str(cfg["runtime"]),
    ]
    if cfg.get("adminpassword"):
        cmd += ["--adminpassword", cfg["adminpassword"]]
    if cfg.get("profilepassword"):
        cmd += ["--profilepassword", cfg["profilepassword"]]
    if cfg.get("drop_path"):
        cmd += ["--drop-path", cfg["drop_path"]]
    if cfg.get("project"):
        cmd += ["--project", cfg["project"]]
    if comment:
        cmd += ["--file-comment", comment]
    if submission_comment:
        cmd += ["--submission-comment", submission_comment]
    if cfg.get("wait_absorber", True):
        cmd.append("--wait-absorber")
    if exec_arguments:
        cmd += ["--exec_arguments", exec_arguments]
    cmd += ["--json", str(exe_path)]

    redacted = list(cmd)
    for flag in ("--adminpassword", "--profilepassword"):
        if flag in redacted:
            idx = redacted.index(flag)
            if idx + 1 < len(redacted):
                redacted[idx + 1] = "***"
    return cmd, redacted


def wait_for_submission_final(
    url: str,
    submission_id: int,
    adminpassword: str,
    timeout_s: int,
) -> Optional[dict]:
    deadline = time.time() + timeout_s
    last = None
    while time.time() <= deadline:
        try:
            sub = api_get_json(url, f"/api/submissions/{submission_id}", adminpassword, retries=2)
            if isinstance(sub, dict):
                last = sub
                status = sub.get("status")
                absorber = sub.get("absorber_status", "")
                if status in ("finished", "error") and absorber in (
                    "finished",
                    "error",
                    "",
                    None,
                ):
                    return sub
                if status == "error":
                    return sub
        except Exception:
            pass
        time.sleep(5)
    return last


# ---------------------------------------------------------------------------
# Result normalization
# ---------------------------------------------------------------------------


def extract_process_output(raw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "raw": raw if isinstance(raw, str) else ("" if raw is None else str(raw)),
        "stdout": "",
        "stderr": "",
        "parse_mode": "empty",
        "meta": {},
    }
    raw_text = out["raw"]
    if not raw_text.strip():
        return out
    try:
        obj = json.loads(raw_text)
    except (ValueError, TypeError):
        out["stdout"] = raw_text
        out["parse_mode"] = "plain"
        return out

    if isinstance(obj, str):
        out["stdout"] = obj
        out["parse_mode"] = "json-string"
    elif isinstance(obj, dict):
        stdout = obj.get("stdout", obj.get("Stdout", ""))
        stderr = obj.get("stderr", obj.get("Stderr", ""))
        if not isinstance(stdout, str):
            stdout = "" if stdout is None else str(stdout)
        if not isinstance(stderr, str):
            stderr = "" if stderr is None else str(stderr)
        if not stdout and not stderr:
            # e.g. {"pid": 0} when the agent did not capture any output.
            out["parse_mode"] = "json-no-output"
        else:
            out["parse_mode"] = "json"
        out["stdout"] = stdout
        out["stderr"] = stderr
        out["meta"] = {
            k: v for k, v in obj.items() if k not in ("stdout", "stderr", "Stdout", "Stderr")
        }
    else:
        out["stdout"] = raw_text
        out["parse_mode"] = "json-other"
    return out


def determine_expected_patterns(technique_name: str, exec_arguments: str) -> list[str]:
    payload_match = re.search(r"--payload\s+(\S+)", exec_arguments or "")
    payload = payload_match.group(1).strip("\"'") if payload_match else "print_message"
    if payload != "print_message" and payload in PAYLOAD_EVIDENCE_PATTERNS:
        return list(PAYLOAD_EVIDENCE_PATTERNS[payload])
    return list(EVIDENCE_PATTERNS.get(technique_name, []))


def normalize_alerts(alerts: Any, technique: str, submission_id: Any) -> list[dict[str, Any]]:
    if not isinstance(alerts, list):
        return []
    normalized = []
    for a in alerts:
        if not isinstance(a, dict):
            continue
        raw = a.get("raw")
        item = {
            "technique": technique,
            "submission_id": submission_id,
            "id": a.get("id"),
            "alert_id": a.get("alert_id"),
            "source": a.get("source"),
            "title": a.get("title"),
            "severity": a.get("severity"),
            "category": a.get("category"),
            "detection_source": a.get("detection_source", a.get("detectionSource")),
            "detected_at": a.get("detected_at", a.get("detectedAt")),
            "additional_data": a.get("additional_data"),
            "raw": raw,
        }
        normalized.append(item)
    return normalized


def parse_agent_process_log(agent_logs: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "process_completed_entries": [],
        "stdout_length": None,
        "stderr_length": None,
    }
    pat = re.compile(
        r"Process\s+(\d+)\s+completed\.\s+Stdout length:\s*(\d+),\s*Stderr length:\s*(\d+)"
    )
    for m in pat.finditer(agent_logs or ""):
        entry = {
            "pid": int(m.group(1)),
            "stdout_length": int(m.group(2)),
            "stderr_length": int(m.group(3)),
        }
        info["process_completed_entries"].append(entry)
    if info["process_completed_entries"]:
        last = info["process_completed_entries"][-1]
        info["stdout_length"] = last["stdout_length"]
        info["stderr_length"] = last["stderr_length"]
    return info


def build_result(
    *,
    technique: dict[str, Any],
    cfg: dict[str, Any],
    batch_dir: Path,
    attempt_dir: Path,
    exe_path: Path,
    exec_arguments: str,
    attempt_no: int,
    started_at: str,
    finished_at: str,
    duration_s: float,
    oracle_cmd_redacted: list[str],
    returncode: int,
    timed_out: bool,
    oracle: Optional[dict],
    submission: Optional[dict],
    submission_id: Optional[int],
    error: Optional[str],
) -> dict[str, Any]:
    def rel(p: Path) -> str:
        try:
            return str(p.relative_to(batch_dir))
        except ValueError:
            return str(p)

    process_output_raw = ""
    stdout_text = ""
    stderr_text = ""
    process_output_meta: dict[str, Any] = {}
    parse_mode = "empty"
    if submission:
        process_output_raw = submission.get("process_output") or ""
        parsed = extract_process_output(process_output_raw)
        stdout_text = parsed["stdout"]
        stderr_text = parsed["stderr"]
        process_output_meta = parsed["meta"]
        parse_mode = parsed["parse_mode"]
    elif oracle:
        # On error results there is no submission; keep the oracle's error text.
        stdout_text = ""

    combined_for_evidence = stdout_text
    expected_patterns = determine_expected_patterns(technique["name"], exec_arguments)
    matched_patterns = [p for p in expected_patterns if re.search(p, combined_for_evidence)]
    if not expected_patterns:
        generic = [
            r"\[\+\] verified",
            r"\[\+\] .*payload.*completed",
            r"\[\+\] .*shellcode executed",
            r"\[\+\] target process still running and stable",
        ]
        matched_patterns = [p for p in generic if re.search(p, combined_for_evidence)]
        technique_verified = bool(matched_patterns)
    else:
        technique_verified = len(matched_patterns) == len(expected_patterns)

    failure_lines = [
        line.strip()
        for line in (stdout_text + "\n" + stderr_text).splitlines()
        if line.strip().startswith("[-]")
    ]
    warning_lines = [
        line.strip()
        for line in (stdout_text + "\n" + stderr_text).splitlines()
        if line.strip().startswith("[!]")
    ]

    agent_logs = (submission or {}).get("agent_logs") or ""
    server_logs = (submission or {}).get("server_logs") or ""
    rededr_events = (submission or {}).get("rededr_events") or ""
    rededr_logs = (submission or {}).get("rededr_logs") or ""
    agent_process = parse_agent_process_log(agent_logs)

    alerts_any = None
    if oracle and isinstance(oracle.get("alerts"), list):
        alerts_any = oracle["alerts"]
    elif submission and isinstance(submission.get("alerts"), list):
        alerts_any = submission["alerts"]
    alerts = normalize_alerts(alerts_any, technique["name"], submission_id)
    # If the full submission has alerts missing from the oracle result, merge by alert_id.
    if submission and isinstance(submission.get("alerts"), list):
        seen_ids = {a.get("alert_id") for a in alerts}
        for extra in normalize_alerts(submission["alerts"], technique["name"], submission_id):
            if extra.get("alert_id") not in seen_ids:
                alerts.append(extra)
                seen_ids.add(extra.get("alert_id"))

    verdict = None
    detected = False
    if oracle:
        verdict = oracle.get("edrVerdict") or oracle.get("verdict")
        detected = bool(oracle.get("detected"))
    if submission:
        verdict = verdict or submission.get("edr_verdict")
        if submission.get("edr_verdict") in ALERT_POSITIVE_VERDICTS:
            detected = True
        if alerts:
            detected = True
    status = oracle.get("status") if oracle else None
    detection_stage = oracle.get("detectionStage") if oracle else None
    execution_started = oracle.get("executionStarted") if oracle else None

    mde_alerts = [a for a in alerts if "mde" in str(a.get("source", "")).lower()]
    local_alerts = [a for a in alerts if "defender" in str(a.get("source", "")).lower()]

    result: dict[str, Any] = {
        "technique": {
            "id": technique["id"],
            "name": technique["name"],
            "short_name": technique["short_name"],
            "path": str(technique["dir"]),
            "exe": str(exe_path),
            "exe_sha256": sha256_file(exe_path) if exe_path.is_file() else None,
            "exe_size": exe_path.stat().st_size if exe_path.is_file() else None,
            "exec_arguments": exec_arguments,
        },
        "run": {
            "attempt": attempt_no,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_s": round(duration_s, 3),
            "submission_id": submission_id,
            "returncode": returncode,
            "timed_out": timed_out,
            "profile": cfg["profile"],
            "url": cfg["url"],
            "runtime": cfg["runtime"],
            "drop_path": cfg.get("drop_path", ""),
            "project": cfg.get("project", ""),
            "wait_absorber": cfg.get("wait_absorber", True),
        },
        "detection": {
            "detected": detected,
            "verdict": verdict,
            "status": status,
            "detection_stage": detection_stage,
            "execution_started": execution_started,
            "alert_count": len(alerts),
            "mde_cloud_alert_count": len(mde_alerts),
            "defender_local_alert_count": len(local_alerts),
            "alerts": [
                {
                    "source": a.get("source"),
                    "title": a.get("title"),
                    "severity": a.get("severity"),
                    "category": a.get("category"),
                    "detection_source": a.get("detection_source"),
                    "detected_at": a.get("detected_at"),
                    "alert_id": a.get("alert_id"),
                }
                for a in alerts
            ],
        },
        "execution_evidence": {
            "technique_verified": technique_verified,
            "expected_patterns": expected_patterns,
            "matched_patterns": matched_patterns,
            "failure_lines": failure_lines,
            "warning_lines": warning_lines,
            "stdout_length": len(stdout_text),
            "stderr_length": len(stderr_text),
            "process_output_present": bool(stdout_text or stderr_text),
            "process_output_parse_mode": parse_mode,
            "process_output_meta": process_output_meta,
            "agent_process_completed": agent_process["process_completed_entries"],
            "agent_stdout_length": agent_process["stdout_length"],
            "agent_stderr_length": agent_process["stderr_length"],
            "submission_status": (submission or {}).get("status"),
            "agent_phase": (submission or {}).get("agent_phase"),
            "absorber_status": (submission or {}).get("absorber_status"),
            "edr_verdict": (submission or {}).get("edr_verdict"),
        },
        "oracle": oracle,
        "error": error,
        "submission_fetch_ok": submission is not None,
        "artifacts": {
            "directory": rel(attempt_dir),
            "command": rel(attempt_dir / "command.json"),
            "oracle_stdout": rel(attempt_dir / "oracle_stdout.txt"),
            "oracle_stderr": rel(attempt_dir / "oracle_stderr.txt"),
            "oracle_result": rel(attempt_dir / "oracle_result.json"),
            "submission": rel(attempt_dir / "submission.json"),
            "process_output_raw": rel(attempt_dir / "process_output_raw.txt"),
            "process_stdout": rel(attempt_dir / "process_stdout.txt"),
            "process_stderr": rel(attempt_dir / "process_stderr.txt"),
            "alerts": rel(attempt_dir / "alerts.json"),
            "alerts_dir": rel(attempt_dir / "alerts"),
            "server_logs": rel(attempt_dir / "server_logs.txt"),
            "agent_logs": rel(attempt_dir / "agent_logs.txt"),
            "rededr_events": rel(attempt_dir / "rededr_events.txt"),
            "rededr_logs": rel(attempt_dir / "rededr_logs.txt"),
            "binary_copy": rel(technique["_batch_dir"] / "app.exe") if "_batch_dir" in technique else None,
        },
        # These are populated by run_one_attempt for easier aggregation.
        "_alerts_full": alerts,
        "_stdout_text": stdout_text,
        "_stderr_text": stderr_text,
        "_agent_logs": agent_logs,
        "_server_logs": server_logs,
        "_rededr_events": rededr_events,
        "_rededr_logs": rededr_logs,
        "_process_output_raw": process_output_raw,
        "_oracle_cmd_redacted": oracle_cmd_redacted,
    }
    return result


def strip_internal_fields(result: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in result.items() if not k.startswith("_")}


def save_attempt_artifacts(
    *,
    attempt_dir: Path,
    result: dict[str, Any],
    oracle_raw_stdout: str,
    oracle_raw_stderr: str,
) -> None:
    attempt_dir.mkdir(parents=True, exist_ok=True)
    oracle = result.get("oracle")
    write_json_atomic(
        attempt_dir / "command.json",
        {
            "command": result.get("_oracle_cmd_redacted"),
            "started_at": result["run"]["started_at"],
            "finished_at": result["run"]["finished_at"],
            "returncode": result["run"]["returncode"],
            "timed_out": result["run"]["timed_out"],
        },
    )
    write_text_atomic(attempt_dir / "oracle_stdout.txt", oracle_raw_stdout)
    write_text_atomic(attempt_dir / "oracle_stderr.txt", oracle_raw_stderr)
    if oracle is not None:
        write_json_atomic(attempt_dir / "oracle_result.json", oracle)

    submission = result.get("_submission")
    if submission is not None:
        write_json_atomic(attempt_dir / "submission.json", submission)
    else:
        write_text_atomic(attempt_dir / "submission.json", "")

    write_text_atomic(attempt_dir / "process_output_raw.txt", result.get("_process_output_raw", ""))
    write_text_atomic(attempt_dir / "process_stdout.txt", result.get("_stdout_text", ""))
    write_text_atomic(attempt_dir / "process_stderr.txt", result.get("_stderr_text", ""))
    write_text_atomic(attempt_dir / "server_logs.txt", result.get("_server_logs", ""))
    write_text_atomic(attempt_dir / "agent_logs.txt", result.get("_agent_logs", ""))
    write_text_atomic(attempt_dir / "rededr_events.txt", result.get("_rededr_events", ""))
    write_text_atomic(attempt_dir / "rededr_logs.txt", result.get("_rededr_logs", ""))

    alerts = result.get("_alerts_full", [])
    write_json_atomic(attempt_dir / "alerts.json", alerts)
    alerts_dir = attempt_dir / "alerts"
    if alerts_dir.exists():
        shutil.rmtree(alerts_dir)
    alerts_dir.mkdir(parents=True, exist_ok=True)
    for idx, alert in enumerate(alerts):
        ident = sanitize_name(str(alert.get("alert_id") or idx))[:80]
        write_json_atomic(alerts_dir / f"{idx:03d}-{ident}.json", alert)


# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------


def md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def regenerate_summaries(
    batch_dir: Path,
    batch_meta: dict[str, Any],
    results: list[dict[str, Any]],
) -> None:
    public_results = [strip_internal_fields(r) for r in results]
    write_json_atomic(batch_dir / "summary.json", {"batch": batch_meta, "results": public_results})

    # results.jsonl
    write_text_atomic(
        batch_dir / "results.jsonl",
        "".join(json.dumps(r, ensure_ascii=False, default=str) + "\n" for r in public_results),
    )

    # alerts.jsonl / evidence.jsonl
    alert_lines = []
    evidence_lines = []
    for r in results:
        for a in r.get("_alerts_full", []):
            alert_lines.append(json.dumps(a, ensure_ascii=False, default=str))
        evidence_lines.append(
            json.dumps(
                {
                    "technique": r["technique"]["name"],
                    "submission_id": r["run"]["submission_id"],
                    "verified": r["execution_evidence"]["technique_verified"],
                    "matched_patterns": r["execution_evidence"]["matched_patterns"],
                    "failure_lines": r["execution_evidence"]["failure_lines"],
                    "stdout_length": r["execution_evidence"]["stdout_length"],
                    "stderr_length": r["execution_evidence"]["stderr_length"],
                    "agent_process_completed": r["execution_evidence"]["agent_process_completed"],
                    "stdout": r.get("_stdout_text", ""),
                    "stderr": r.get("_stderr_text", ""),
                },
                ensure_ascii=False,
                default=str,
            )
        )
    write_text_atomic(batch_dir / "alerts.jsonl", "\n".join(alert_lines) + ("\n" if alert_lines else ""))
    write_text_atomic(batch_dir / "evidence.jsonl", "\n".join(evidence_lines) + ("\n" if evidence_lines else ""))

    # summary.csv
    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(
        [
            "technique_id",
            "technique",
            "exec_arguments",
            "submission_id",
            "detected",
            "verdict",
            "status",
            "detection_stage",
            "execution_started",
            "mde_cloud_alerts",
            "defender_local_alerts",
            "alert_titles",
            "technique_verified",
            "failure_lines",
            "artifact_dir",
        ]
    )
    for r in results:
        d = r["detection"]
        e = r["execution_evidence"]
        writer.writerow(
            [
                r["technique"]["id"],
                r["technique"]["name"],
                r["technique"].get("exec_arguments", ""),
                r["run"]["submission_id"],
                d["detected"],
                d["verdict"],
                d["status"],
                d["detection_stage"],
                d["execution_started"],
                d["mde_cloud_alert_count"],
                d["defender_local_alert_count"],
                "; ".join(str(a.get("title") or "") for a in d["alerts"]),
                e["technique_verified"],
                " | ".join(e["failure_lines"][:3]),
                r["artifacts"]["directory"],
            ]
        )
    write_text_atomic(batch_dir / "summary.csv", csv_buf.getvalue())

    # summary.md
    lines = [
        f"# MDE test run - {batch_meta.get('batch_id')}",
        "",
        f"- Started: {batch_meta.get('started_at')}",
        f"- Updated: {now_iso()}",
        f"- Profile: `{batch_meta.get('config', {}).get('profile')}` @ `{batch_meta.get('config', {}).get('url')}`",
        f"- Commit: `{batch_meta.get('git', {}).get('commit', '')}`"
        + (" (dirty)" if batch_meta.get("git", {}).get("dirty") else ""),
        f"- Techniques completed: {len(results)}",
        "",
        "| # | Technique | Args | Sub | Detected | Verdict | Stage | Executed | MDE alerts | Local alerts | Technique verified |",
        "|---:|---|---|---:|:---:|---|---|:---:|---:|---:|:---:|",
    ]
    for r in results:
        d = r["detection"]
        e = r["execution_evidence"]
        lines.append(
            "| {id} | {name} | `{args}` | {sub} | {det} | {verdict} | {stage} | {executed} | {mde} | {local} | {verified} |".format(
                id=r["technique"]["id"],
                name=md_escape(r["technique"]["name"]),
                args=md_escape(r["technique"].get("exec_arguments", "")),
                sub=md_escape(r["run"].get("submission_id")),
                det="YES" if d.get("detected") else "no",
                verdict=md_escape(d.get("verdict")),
                stage=md_escape(d.get("detection_stage")),
                executed=md_escape(d.get("execution_started")),
                mde=d.get("mde_cloud_alert_count", 0),
                local=d.get("defender_local_alert_count", 0),
                verified="yes" if e.get("technique_verified") else "NO",
            )
        )
    lines += ["", "## Per-technique details", ""]
    for r in results:
        d = r["detection"]
        e = r["execution_evidence"]
        lines.append(f"### {r['technique']['id']}. {r['technique']['name']}")
        lines.append("")
        lines.append(f"- Artifact directory: `{r['artifacts']['directory']}`")
        lines.append(f"- Submission: `{r['run'].get('submission_id')}`")
        lines.append(
            f"- Detection: detected={d['detected']}, verdict={d['verdict']}, "
            f"status={d['status']}, stage={d['detection_stage']}, execution_started={d['execution_started']}"
        )
        lines.append(
            f"- Execution evidence: verified={e['technique_verified']}, "
            f"stdout_len={e['stdout_length']}, stderr_len={e['stderr_length']}, "
            f"agent_process={e['agent_process_completed']}"
        )
        if d["alerts"]:
            lines.append("- Alerts:")
            for a in d["alerts"]:
                lines.append(
                    f"  - [{a.get('source')}] {a.get('title')} "
                    f"(severity={a.get('severity')}, source={a.get('detection_source')})"
                )
        if e["matched_patterns"]:
            lines.append("- Matched evidence patterns: " + ", ".join(f"`{p}`" for p in e["matched_patterns"]))
        if e["failure_lines"]:
            lines.append("- Failure lines:")
            for fl in e["failure_lines"][:5]:
                lines.append(f"  - `{fl}`")
        if r.get("error"):
            lines.append(f"- Runner/oracle error: `{r['error']}`")
        lines.append("")
    write_text_atomic(batch_dir / "summary.md", "\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# Main per-technique workflow
# ---------------------------------------------------------------------------


def run_one_attempt(
    *,
    technique: dict[str, Any],
    cfg: dict[str, Any],
    batch_dir: Path,
    attempt_dir: Path,
    attempt_no: int,
    exec_arguments: str,
) -> dict[str, Any]:
    attempt_dir.mkdir(parents=True, exist_ok=True)

    exe_copy = batch_dir / technique["name"] / "app.exe"
    exe_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(technique["exe"], exe_copy)

    started_at = now_iso()
    t0 = time.time()
    comment = f"procinj {technique['name']} ({cfg.get('git_commit', '')[:12]}) payload-args={exec_arguments or 'default'}"
    submission_comment = f"procinj MDE test {technique['name']} attempt {attempt_no}"
    cmd, cmd_redacted = build_detonate_command(
        cfg, exe_copy, exec_arguments, comment, submission_comment
    )
    print(f"    [$ {shlex.join(cmd_redacted)}]", flush=True)
    returncode, stdout, stderr, timed_out = run_subprocess_with_timeout(
        cmd, cfg["timeout"], REPO_ROOT
    )
    duration = time.time() - t0
    finished_at = now_iso()

    write_text_atomic(attempt_dir / "oracle_stdout.txt", stdout)
    write_text_atomic(attempt_dir / "oracle_stderr.txt", stderr)
    write_json_atomic(
        attempt_dir / "command.json",
        {
            "command": cmd_redacted,
            "started_at": started_at,
            "finished_at": finished_at,
            "returncode": returncode,
            "timed_out": timed_out,
        },
    )

    oracle = last_json_object(stdout) or last_json_object(stderr)
    submission_id: Optional[int] = None
    if isinstance(oracle, dict):
        val = oracle.get("submissionId")
        if isinstance(val, int) and val > 0:
            submission_id = val
    if submission_id is None:
        m = re.search(r"Submission ID:\s*(\d+)", stdout + "\n" + stderr)
        if m:
            submission_id = int(m.group(1))

    submission: Optional[dict] = None
    fetch_error: Optional[str] = None
    if submission_id is not None:
        try:
            if timed_out:
                submission = wait_for_submission_final(
                    cfg["url"], submission_id, cfg.get("adminpassword", ""),
                    cfg["submission_poll_timeout"],
                )
            else:
                submission = api_get_json(
                    cfg["url"],
                    f"/api/submissions/{submission_id}",
                    cfg.get("adminpassword", ""),
                    retries=3,
                )
        except Exception as e:  # noqa: BLE001
            fetch_error = f"fetch submission {submission_id} failed: {e}"

    error_parts = []
    if timed_out:
        error_parts.append(f"detonatecmd timed out after {cfg['timeout']}s")
    if returncode != 0 and not oracle:
        error_parts.append(f"detonatecmd exited {returncode} without JSON")
    if isinstance(oracle, dict) and oracle.get("status") == "error":
        error_parts.append(str(oracle.get("error") or oracle.get("message") or "oracle status=error"))
    if oracle is None and not timed_out:
        error_parts.append("no JSON result parsed from detonatecmd output")
    if fetch_error:
        error_parts.append(fetch_error)
    error = "; ".join(error_parts) if error_parts else None

    result = build_result(
        technique=technique,
        cfg=cfg,
        batch_dir=batch_dir,
        attempt_dir=attempt_dir,
        exe_path=exe_copy,
        exec_arguments=exec_arguments,
        attempt_no=attempt_no,
        started_at=started_at,
        finished_at=finished_at,
        duration_s=duration,
        oracle_cmd_redacted=cmd_redacted,
        returncode=returncode,
        timed_out=timed_out,
        oracle=oracle if isinstance(oracle, dict) else None,
        submission=submission if isinstance(submission, dict) else None,
        submission_id=submission_id,
        error=error,
    )
    # Internal copies for artifact writing/aggregation.
    result["_submission"] = submission if isinstance(submission, dict) else None
    save_attempt_artifacts(
        attempt_dir=attempt_dir,
        result=result,
        oracle_raw_stdout=stdout,
        oracle_raw_stderr=stderr,
    )
    write_json_atomic(attempt_dir / "result.json", strip_internal_fields(result))
    return result


def attempt_is_retryable(result: dict[str, Any]) -> bool:
    oracle = result.get("oracle")
    if result["run"]["timed_out"]:
        return True
    if not isinstance(oracle, dict):
        return True
    if oracle.get("status") == "error":
        return True
    verdict = oracle.get("edrVerdict")
    if verdict in ("error", "observation_failed"):
        return True
    return False


def run_technique(
    *,
    technique: dict[str, Any],
    cfg: dict[str, Any],
    batch_dir: Path,
    exec_arguments: str,
) -> dict[str, Any]:
    tech_dir = batch_dir / technique["name"]
    tech_dir.mkdir(parents=True, exist_ok=True)

    if cfg.get("build"):
        print(f"  [build] make in {technique['dir']}", flush=True)
        ok, msg = build_technique(technique, tech_dir / "build.log")
        if not ok:
            print(f"  [build] FAILED: {msg}", flush=True)
            result = {
                "technique": {
                    "id": technique["id"],
                    "name": technique["name"],
                    "short_name": technique["short_name"],
                    "path": str(technique["dir"]),
                    "exe": str(technique["exe"]),
                    "exe_sha256": None,
                    "exe_size": None,
                    "exec_arguments": exec_arguments,
                },
                "run": {
                    "attempt": 0,
                    "started_at": now_iso(),
                    "finished_at": now_iso(),
                    "duration_s": 0,
                    "submission_id": None,
                    "returncode": None,
                    "timed_out": False,
                    "profile": cfg["profile"],
                    "url": cfg["url"],
                    "runtime": cfg["runtime"],
                },
                "detection": {
                    "detected": False,
                    "verdict": "build_error",
                    "status": "error",
                    "detection_stage": None,
                    "execution_started": None,
                    "alert_count": 0,
                    "mde_cloud_alert_count": 0,
                    "defender_local_alert_count": 0,
                    "alerts": [],
                },
                "execution_evidence": {
                    "technique_verified": False,
                    "expected_patterns": [],
                    "matched_patterns": [],
                    "failure_lines": [msg],
                    "warning_lines": [],
                    "stdout_length": 0,
                    "stderr_length": 0,
                    "process_output_present": False,
                    "process_output_parse_mode": "empty",
                    "process_output_meta": {},
                    "agent_process_completed": [],
                    "agent_stdout_length": None,
                    "agent_stderr_length": None,
                    "submission_status": None,
                    "agent_phase": None,
                    "absorber_status": None,
                    "edr_verdict": None,
                },
                "oracle": None,
                "error": f"build failed: {msg}",
                "submission_fetch_ok": False,
                "artifacts": {"directory": str(tech_dir.relative_to(batch_dir)), "build_log": str((tech_dir / "build.log").relative_to(batch_dir))},
                "_alerts_full": [],
                "_stdout_text": "",
                "_stderr_text": "",
                "_agent_logs": "",
                "_server_logs": "",
                "_rededr_events": "",
                "_rededr_logs": "",
                "_process_output_raw": "",
                "_oracle_cmd_redacted": None,
            }
            write_json_atomic(tech_dir / "result.json", strip_internal_fields(result))
            return result

    if not technique["exe"].is_file():
        # Try building automatically when the binary is missing.
        print(f"  [build] {technique['exe'].name} missing; running make", flush=True)
        ok, msg = build_technique(technique, tech_dir / "build.log")
        if not ok:
            raise RuntimeError(f"{technique['name']}: {technique['exe']} missing and build failed: {msg}")

    technique["_batch_dir"] = tech_dir
    results: list[dict[str, Any]] = []
    final_result: Optional[dict[str, Any]] = None
    max_attempts = cfg["attempts"]
    for attempt_no in range(1, max_attempts + 1):
        attempt_dir = tech_dir / f"attempt-{attempt_no:02d}"
        print(
            f"  [{technique['name']}] submission attempt {attempt_no}/{max_attempts}",
            flush=True,
        )
        result = run_one_attempt(
            technique=technique,
            cfg=cfg,
            batch_dir=batch_dir,
            attempt_dir=attempt_dir,
            attempt_no=attempt_no,
            exec_arguments=exec_arguments,
        )
        results.append(result)
        final_result = result
        d = result["detection"]
        e = result["execution_evidence"]
        print(
            f"  [{technique['name']}] submission={result['run'].get('submission_id')} "
            f"detected={d['detected']} verdict={d['verdict']} "
            f"stage={d['detection_stage']} executed={d['execution_started']} "
            f"verified={e['technique_verified']} alerts={d['alert_count']}",
            flush=True,
        )
        if not attempt_is_retryable(result):
            break
        if attempt_no < max_attempts:
            delay = cfg["retry_delay"]
            print(
                f"  [{technique['name']}] retryable failure ({result.get('error')}); "
                f"sleeping {delay}s before retry",
                flush=True,
            )
            time.sleep(delay)

    assert final_result is not None
    # Persist a technique-level result combining attempt metadata.
    tech_result = strip_internal_fields(final_result)
    tech_result["attempts"] = [
        {
            "attempt": r["run"]["attempt"],
            "attempt_dir": r["artifacts"]["directory"],
            "submission_id": r["run"]["submission_id"],
            "status": r["oracle"].get("status") if isinstance(r.get("oracle"), dict) else None,
            "verdict": r["detection"]["verdict"],
            "detected": r["detection"]["detected"],
            "technique_verified": r["execution_evidence"]["technique_verified"],
            "error": r.get("error"),
        }
        for r in results
    ]
    tech_result["artifacts"]["directory"] = str(final_result["artifacts"]["directory"])
    write_json_atomic(tech_dir / "result.json", tech_result)
    return final_result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run procinj techniques against MDE through Detonator/detonatecmd.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples:", 1)[1] if "Examples:" in __doc__ else None,
    )
    p.add_argument(
        "techniques",
        nargs="*",
        help="Technique numbers/names/dirs (e.g. 1 3 12 or 1_classic). Default: all.",
    )
    p.add_argument("--list", action="store_true", help="List available techniques and exit.")
    p.add_argument("--dry-run", action="store_true", help="Show what would be submitted and exit.")
    p.add_argument(
        "--env-file",
        default=os.environ.get("MUTAGEN_ENV_FILE", str(DEFAULT_ENV_FILE)),
        help=f"Environment/config file (default: {DEFAULT_ENV_FILE})",
    )
    p.add_argument("--detonate-cmd", default=None, help="Path to detonatecmd.py")
    p.add_argument("--url", default=None, help="Detonator API URL")
    p.add_argument("--profile", default=None, help="Detonator profile name")
    p.add_argument("--adminpassword", default=None, help="Detonator API admin password")
    p.add_argument("--profilepassword", default=None, help="Detonator profile password")
    p.add_argument("--project", default=None, help=f"Detonator project label (default: {DEFAULT_PROJECT})")
    p.add_argument("--runtime", type=int, default=None, help=f"Detonation runtime seconds (default: {DEFAULT_RUNTIME})")
    p.add_argument("--timeout", type=int, default=None, help=f"detonatecmd timeout seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--attempts", type=int, default=None, help=f"Maximum attempts per technique (default: {DEFAULT_ATTEMPTS})")
    p.add_argument("--retry-delay", type=int, default=None, help=f"Seconds between retries (default: {DEFAULT_RETRY_DELAY})")
    p.add_argument(
        "--submission-poll-timeout",
        type=int,
        default=None,
        help=f"Fallback polling timeout after detonatecmd timeout (default: {DEFAULT_SUBMISSION_POLL_TIMEOUT})",
    )
    p.add_argument("--drop-path", default=None, help="Optional Detonator drop path (default: server default)")
    p.add_argument(
        "--exec-arguments",
        default="",
        help='Arguments passed to each app.exe (default: none -> self-victim print_message)',
    )
    p.add_argument("--build", action="store_true", help="Run make in each selected technique before testing")
    p.add_argument("--fail-fast", action="store_true", help="Stop after the first failed technique")
    p.add_argument("--out-dir", default=str(REPO_ROOT / "results"), help="Output base directory")
    p.add_argument("--run-name", default=None, help="Optional batch directory name")
    p.add_argument(
        "--no-wait-absorber",
        action="store_true",
        help="Do not pass --wait-absorber (not recommended for MDE cloud detections)",
    )
    p.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Do not check Detonator /api/health and profile availability first",
    )
    return p.parse_args(argv)


def resolve_config(args: argparse.Namespace) -> dict[str, Any]:
    env_file = Path(args.env_file).expanduser()
    file_env = load_env_file(env_file)
    env = dict(file_env)
    env.update(os.environ)  # process environment wins

    def pick(cli_value: Any, *names: str, default: Any = None) -> Any:
        if cli_value is not None:
            return cli_value
        for name in names:
            value = env.get(name)
            if value is not None and value != "":
                return value
        return default

    cfg: dict[str, Any] = {
        "env_file": str(env_file),
        "python": sys.executable or "python3",
        "detonate_cmd": str(Path(pick(args.detonate_cmd, "DETONATE_CMD", default=DEFAULT_DETONATE_CMD)).expanduser()),
        "url": str(pick(args.url, "DETONATOR_URL", "DETONATOR_SERVER", default=DEFAULT_DETONATOR_URL)).rstrip("/"),
        "profile": str(pick(args.profile, "DETONATOR_PROFILE", default=DEFAULT_PROFILE)),
        "adminpassword": str(
            pick(args.adminpassword, "DETONATOR_ADMINPASSWORD", "DETONATOR_ADMIN_PASSWORD", "ADMINPASSWORD", default="")
        ),
        "profilepassword": str(
            pick(args.profilepassword, "DETONATOR_PROFILEPASSWORD", "DETONATOR_PROFILE_PASSWORD", default="")
        ),
        "project": str(pick(args.project, "DETONATOR_PROJECT", default=DEFAULT_PROJECT)),
        "runtime": int(pick(args.runtime, "DETONATOR_RUNTIME", default=DEFAULT_RUNTIME)),
        "timeout": int(pick(args.timeout, "DETONATOR_TIMEOUT", default=DEFAULT_TIMEOUT)),
        "attempts": max(1, int(pick(args.attempts, "DETONATOR_ATTEMPTS", default=DEFAULT_ATTEMPTS))),
        "retry_delay": max(0, int(pick(args.retry_delay, "DETONATOR_RETRY_DELAY", default=DEFAULT_RETRY_DELAY))),
        "submission_poll_timeout": max(
            10,
            int(
                pick(
                    args.submission_poll_timeout,
                    "DETONATOR_SUBMISSION_POLL_TIMEOUT",
                    default=DEFAULT_SUBMISSION_POLL_TIMEOUT,
                )
            ),
        ),
        "drop_path": str(pick(args.drop_path, "DETONATOR_DROP_PATH", default="")),
        "wait_absorber": not args.no_wait_absorber,
        "build": bool(args.build),
    }
    if cfg["runtime"] < 5 or cfg["runtime"] > 600:
        raise SystemExit("--runtime must be between 5 and 600 seconds")
    if cfg["timeout"] < cfg["runtime"]:
        raise SystemExit("--timeout must be at least --runtime")
    return cfg


def preflight(cfg: dict[str, Any], skip: bool) -> dict[str, Any]:
    det = Path(cfg["detonate_cmd"])
    if not det.is_file():
        raise SystemExit(f"detonatecmd script not found: {det} (set DETONATE_CMD or --detonate-cmd)")
    info: dict[str, Any] = {"profile": None, "available_profiles": []}
    if skip:
        return info
    try:
        health = api_get_json(cfg["url"], "/api/health", cfg["adminpassword"], retries=2)
        info["health"] = health
        profiles = api_get_json(cfg["url"], "/api/profiles", cfg["adminpassword"], retries=2)
        if isinstance(profiles, dict):
            info["available_profiles"] = sorted(profiles.keys())
            profile = profiles.get(cfg["profile"])
            if profile is None:
                raise SystemExit(
                    f"Detonator profile {cfg['profile']!r} not found. "
                    f"Available: {info['available_profiles']}"
                )
            if profile.get("enabled") is False:
                raise SystemExit(f"Detonator profile {cfg['profile']!r} is disabled")
            info["profile"] = {
                "name": profile.get("name"),
                "connector": profile.get("connector"),
                "comment": profile.get("comment"),
                "default_drop_path": profile.get("default_drop_path"),
                "edr_mde_configured": bool(
                    isinstance(profile.get("data"), dict) and profile["data"].get("edr_mde")
                ),
            }
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        raise SystemExit(
            f"Detonator preflight failed for {cfg['url']}: {e}\n"
            "Use --skip-preflight to bypass the health/profile check."
        )
    return info


def print_techniques(all_techs: list[dict[str, Any]]) -> None:
    print(f"{'#':>2}  {'technique':<30} {'app.exe':<9} evidence patterns")
    for t in all_techs:
        exe = "yes" if t["exe"].is_file() else "MISSING"
        pats = len(EVIDENCE_PATTERNS.get(t["name"], []))
        print(f"{t['id']:>2}  {t['name']:<30} {exe:<9} {pats} pattern(s)")


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    all_techs = discover_techniques()
    if not all_techs:
        raise SystemExit(f"No techniques found under {TECHNIQUES_DIR}")
    if args.list:
        print_techniques(all_techs)
        return 0

    selected = select_techniques(all_techs, args.techniques)
    cfg = resolve_config(args)
    cfg["git_commit"] = git_metadata().get("commit", "")
    exec_arguments = (args.exec_arguments or "").strip()

    if args.dry_run:
        batch_id = args.run_name or "dry-run"
        print(f"Config: {json.dumps({k: ('***' if 'password' in k and v else v) for k, v in cfg.items()}, indent=2)}")
        print(f"Output base: {Path(args.out_dir).expanduser().resolve() / batch_id}")
        for t in selected:
            print(f"\n[{t['id']}] {t['name']}")
            if not t["exe"].is_file():
                print(f"  (app.exe missing; would run make{' because --build' if args.build else ''})")
                continue
            dummy_cfg = dict(cfg)
            dummy_cfg["python"] = cfg["python"]
            cmd, redacted = build_detonate_command(
                dummy_cfg,
                t["exe"],
                exec_arguments,
                f"procinj {t['name']} ({cfg['git_commit'][:12]})",
                f"procinj MDE test {t['name']}",
            )
            print(f"  $ {shlex.join(redacted)}")
            print(f"  expected evidence: {determine_expected_patterns(t['name'], exec_arguments)}")
        return 0

    preflight_info = preflight(cfg, args.skip_preflight)

    base_out = Path(args.out_dir).expanduser().resolve()
    batch_id = args.run_name or datetime.now().strftime("run-%Y%m%d-%H%M%S")
    batch_dir = base_out / batch_id
    if batch_dir.exists() and args.run_name is None:
        suffix = 2
        while (base_out / f"{batch_id}-{suffix}").exists():
            suffix += 1
        batch_id = f"{batch_id}-{suffix}"
        batch_dir = base_out / batch_id
    batch_dir.mkdir(parents=True, exist_ok=False)

    batch_meta: dict[str, Any] = {
        "batch_id": batch_id,
        "started_at": now_iso(),
        "finished_at": None,
        "techniques_requested": [t["name"] for t in selected],
        "exec_arguments": exec_arguments,
        "config": {
            **{k: v for k, v in cfg.items() if k not in ("adminpassword", "profilepassword")},
            "adminpassword_set": bool(cfg.get("adminpassword")),
            "profilepassword_set": bool(cfg.get("profilepassword")),
            "detonate_cmd": cfg["detonate_cmd"],
            "url": cfg["url"],
            "profile": cfg["profile"],
            "runtime": cfg["runtime"],
            "timeout": cfg["timeout"],
            "project": cfg["project"],
        },
        "git": git_metadata(),
        "preflight": preflight_info,
    }
    write_json_atomic(batch_dir / "batch.json", batch_meta)

    print("=" * 78)
    print(f"procinj -> Detonator/MDE test batch: {batch_dir}")
    print(
        f"profile={cfg['profile']} url={cfg['url']} runtime={cfg['runtime']}s "
        f"techniques={len(selected)} args={exec_arguments or '(default)'}"
    )
    if preflight_info.get("profile"):
        print(f"profile info: {preflight_info['profile']}")
    print("=" * 78, flush=True)

    results: list[dict[str, Any]] = []
    exit_code = 0
    interrupted = False
    try:
        for idx, t in enumerate(selected, start=1):
            print(f"\n[{idx}/{len(selected)}] {t['name']}", flush=True)
            try:
                res = run_technique(
                    technique=t,
                    cfg=cfg,
                    batch_dir=batch_dir,
                    exec_arguments=exec_arguments,
                )
            except KeyboardInterrupt:
                raise
            except Exception as e:  # noqa: BLE001 - keep later techniques running
                print(f"  [{t['name']}] ERROR: {e}", flush=True)
                res = {
                    "technique": {
                        "id": t["id"],
                        "name": t["name"],
                        "short_name": t["short_name"],
                        "path": str(t["dir"]),
                        "exe": str(t["exe"]),
                        "exe_sha256": sha256_file(t["exe"]) if t["exe"].is_file() else None,
                        "exe_size": t["exe"].stat().st_size if t["exe"].is_file() else None,
                        "exec_arguments": exec_arguments,
                    },
                    "run": {
                        "attempt": 0,
                        "started_at": now_iso(),
                        "finished_at": now_iso(),
                        "duration_s": 0,
                        "submission_id": None,
                        "returncode": None,
                        "timed_out": False,
                        "profile": cfg["profile"],
                        "url": cfg["url"],
                        "runtime": cfg["runtime"],
                    },
                    "detection": {
                        "detected": False,
                        "verdict": "runner_error",
                        "status": "error",
                        "detection_stage": None,
                        "execution_started": None,
                        "alert_count": 0,
                        "mde_cloud_alert_count": 0,
                        "defender_local_alert_count": 0,
                        "alerts": [],
                    },
                    "execution_evidence": {
                        "technique_verified": False,
                        "expected_patterns": determine_expected_patterns(t["name"], exec_arguments),
                        "matched_patterns": [],
                        "failure_lines": [str(e)],
                        "warning_lines": [],
                        "stdout_length": 0,
                        "stderr_length": 0,
                        "process_output_present": False,
                        "process_output_parse_mode": "empty",
                        "process_output_meta": {},
                        "agent_process_completed": [],
                        "agent_stdout_length": None,
                        "agent_stderr_length": None,
                        "submission_status": None,
                        "agent_phase": None,
                        "absorber_status": None,
                        "edr_verdict": None,
                    },
                    "oracle": None,
                    "error": str(e),
                    "submission_fetch_ok": False,
                    "artifacts": {"directory": t["name"]},
                    "_alerts_full": [],
                    "_stdout_text": "",
                    "_stderr_text": "",
                    "_agent_logs": "",
                    "_server_logs": "",
                    "_rededr_events": "",
                    "_rededr_logs": "",
                    "_process_output_raw": "",
                    "_oracle_cmd_redacted": None,
                }
                write_json_atomic(batch_dir / t["name"] / "result.json", strip_internal_fields(res))
            results.append(res)
            regenerate_summaries(batch_dir, batch_meta, results)

            if res.get("error") and args.fail_fast:
                exit_code = 1
                break
    except KeyboardInterrupt:
        interrupted = True
        exit_code = 130
        print("\nInterrupted by user; writing partial summaries...", flush=True)
    finally:
        batch_meta["finished_at"] = now_iso()
        batch_meta["completed_techniques"] = [r["technique"]["name"] for r in results]
        batch_meta["interrupted"] = interrupted
        write_json_atomic(batch_dir / "batch.json", batch_meta)
        regenerate_summaries(batch_dir, batch_meta, results)

    print("\n" + "=" * 78)
    print(f"Batch complete: {batch_dir}")
    print(f"Summary: {batch_dir / 'summary.md'}")
    print(f"JSON:    {batch_dir / 'summary.json'}")
    print(f"Rows:    {len(results)}/{len(selected)}")
    for r in results:
        d = r["detection"]
        e = r["execution_evidence"]
        status = "DETECTED" if d["detected"] else "not-detected"
        if r.get("error"):
            status += f" (error: {r['error']})"
        print(
            f"  {r['technique']['id']:>2} {r['technique']['name']:<28} "
            f"{status:<18} verdict={str(d['verdict']):<16} "
            f"stage={str(d['detection_stage']):<9} verified={e['technique_verified']}"
        )
    print("=" * 78)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
