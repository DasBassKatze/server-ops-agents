"""Запускается на сервере от SSH-пользователя. Тело не покидает сервер."""
import json
import re
import subprocess
import sys


def meaningful(body):
    text = body.decode("utf-8").strip()
    if not text or re.search(r"welcome to nginx|apache2 ubuntu default page|bad gateway|"
                             r"service unavailable|internal server error|gateway timeout|"
                             r"^(\d{3} )?(error|failed|down|unhealthy|maintenance)\b", text, re.I):
        return False
    if text.startswith(("{", "[")):
        value = json.loads(text)
        if isinstance(value, dict):
            if value.get("error") or value.get("errors"):
                return False
            for key in ("status", "healthy", "ready", "ok", "success"):
                if key in value and str(value[key]).lower() not in (
                        "true", "ok", "healthy", "ready", "up", "running", "success", "200"):
                    return False
        return bool(value)
    visible = re.sub(r"<[^>]*>", "", text).strip()
    return len(visible) >= 2 and visible.lower() not in ("false", "null", "undefined", "not found")


def fetch(url, flags):
    cmd = ["curl", "-q", "--noproxy", "*", "--connect-timeout", "2", "--max-time", "4",
           "--max-filesize", "1048576", "-s", "-w", "\n%{http_code}", *flags, url]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        data = proc.stdout.read(1048581)
        if len(data) > 1048580:
            proc.kill()
            raise ValueError
        if proc.wait():
            raise ValueError
    body, code = data.rsplit(b"\n", 1)
    return int(code), body


def check(scheme, port, path, insecure, upstream):
    front, page = fetch(f"{scheme}://127.0.0.1:{port}{path}", ["-k"] if insecure else [])
    socket = isinstance(upstream, str)
    back, body = fetch("http://127.0.0.1" + ("" if socket else f":{upstream}") + path,
                       ["--unix-socket", upstream] if socket else [])
    return dict(front=front, upstream=back, meaningful=meaningful(page) and meaningful(body),
                same=page.strip() == body.strip())


if __name__ == "__main__":
    try:
        print(json.dumps(check(*json.loads(sys.argv[1]))))
    except (ValueError, OSError, RecursionError):
        sys.exit(1)
