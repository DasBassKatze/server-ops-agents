"""В журнал попадают только численные показатели и известные категории."""
import json
import re
from collections import Counter

from agent.redact import MASK, SENSITIVE, mask


def safe_args(tool, args):
    safe = {}
    if not isinstance(args, dict):
        return safe
    for key, value in args.items():
        if key == "name" and tool not in ("logs", "service"):
            continue
        if key in {"schema", "table", "database", "columns", "equals"} and tool not in {
                "databases", "tables", "columns", "constraints", "foreign_keys", "triggers", "preview"}:
            continue
        if key in {"port", "lines", "limit", "insecure"} and type(value) in (int, bool) and abs(value) < 10**9:
            safe[key] = value
        elif key in {"scheme", "path", "source", "manager", "kind"} and value in (
                "http", "https", "/", "/health", "/healthz", "/ready", "journal",
                "supervisor", "nginx_error", "nginx_access", "systemd", "service", "data"):
            safe[key] = value
        elif key in {"name", "schema", "table", "database"} and isinstance(value, str):
            safe[key] = (mask(value) if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}", value)
                         and not SENSITIVE.search(value) else MASK)
        elif key in {"columns", "equals", "evidence", "path", "scheme", "manager", "source",
                    "port", "lines", "limit", "insecure"}:
            safe[key] = MASK
    return safe


def http_status(stdout):
    match = re.fullmatch(r"HTTP ([1-5][0-9]{2})(?: time=[0-9]+(?:\.[0-9]+)?)?", stdout.strip())
    return int(match[1]) if match else None


def nginx_count(stdout):
    return len(re.findall(r"(?m)^[ \t]*\d+[ \t]+\d+[ \t]+nginx[ \t]*$", stdout))


def summary(tool, result):
    out = result.stdout
    data = {"lines": len(out.splitlines()), "truncated": result.truncated}
    if tool == "verify_content" and not result.exit_code:
        try:
            checked = json.loads(out)
            data.update({k: checked[k] for k in ("front", "upstream", "meaningful", "same")
                         if type(checked[k]) in (int, bool)})
        except (ValueError, KeyError, TypeError):
            data["error"] = "unconfirmed"
    elif tool == "discover_services":
        try:
            inventory = json.loads(out)
            data["candidates"] = len(inventory["candidates"])
            data["listeners_confirmed"] = sum(i["owns"] is True and i["pid"] > 0
                                              for i in inventory["candidates"])
        except (ValueError, KeyError, TypeError):
            data["error"] = "unconfirmed"
    elif tool == "web":
        data["http_status"] = http_status(out)
        if result.exit_code:
            data["error"] = {60: "tls_certificate", 7: "connect", 28: "timeout",
                             35: "tls_handshake"}.get(result.exit_code, "curl")
    elif tool == "nginx":
        data["processes"] = nginx_count(out)
    elif tool in {"service", "supervisor_services", "systemd_services"}:
        states = re.findall(r"\b(?:RUNNING|STARTING|STOPPED|BACKOFF|STOPPING|EXITED|FATAL|"
                            r"UNKNOWN|active|inactive|failed|activating|deactivating)\b", out)
        data["states"] = dict(Counter(states))
    elif tool == "postgres":
        data["ready"] = result.exit_code == 0
    elif tool == "disk":
        usage = re.findall(r"\s([0-9]{1,3})%\s", out)
        data["max_used_pct"] = max(map(int, usage), default=None)
    elif tool == "memory":
        match = re.search(r"(?m)^Mem:\s+([0-9]{1,20})\s+([0-9]{1,20})\s", out)
        if match and int(match[1]):
            data["used_pct"] = 100 * int(match[2]) // int(match[1])
    elif tool == "managers":
        data["available"] = sorted(set(re.findall(r"(?m)/(systemctl|supervisorctl|service|rc-service)$", out)))
    return data
