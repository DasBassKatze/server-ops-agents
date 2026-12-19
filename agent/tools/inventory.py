"""Фиксированная диагностика для /usr/bin/python3 -I -S на сервере.

Режим route возвращает только маршрут. В ответ не включаются аргументы команд, переменные
окружения, содержимое файлов конфигурации и произвольный вывод процессов.
"""
import configparser
import glob
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import subprocess
import sys
import time


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def trusted_file(path, root):
    file = Path(path).resolve(strict=True)
    if Path(root) not in file.parents or not file.is_file():
        raise ValueError
    for parent in (file, *file.parents):
        st = parent.stat()
        if st.st_uid or st.st_mode & 0o022:
            raise ValueError
    return file


def read(path, root):
    file = trusted_file(path, root)
    if file.stat().st_size > 512000:
        raise ValueError
    return file.read_text()


def run(args, uid=0):
    p = subprocess.run(args, capture_output=True, text=True, timeout=4, user=uid, group=pwd.getpwuid(uid).pw_gid,
                       extra_groups=[], env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}, cwd="/")
    stopped = (args[:2] == ["/usr/bin/supervisorctl", "pid"]
               and p.returncode in (3, 7) and p.stdout.strip() == "0")
    if p.returncode and not stopped:
        raise ValueError
    return p.stdout


def nginx(path="/etc/nginx/nginx.conf", depth=0):
    if depth > 5:
        raise ValueError
    text = re.sub(r"(?m)#.*$", "", read(path, "/etc/nginx"))

    def include(match):
        pattern = os.path.join("/etc/nginx", match[1])
        if not pattern.startswith("/etc/nginx/") or ".." in pattern:
            raise ValueError
        paths = sorted(glob.glob(pattern))
        if len(paths) > 64:
            raise ValueError
        return "\n".join(nginx(p, depth+1) for p in paths)

    return re.sub(r"\binclude\s+([^\s;]+)\s*;", include, text)


def directives(text):
    """Подмножество синтаксиса Nginx. Границы блоков важны для выбора маршрута."""
    root, stack, words = [], [], []
    current = root
    tokens = re.findall(r"""#[^\n]*|"[^"\\]*"|'[^'\\]*'|[{};]|[^\s{};#'"]+|['"]""", text)
    for token in tokens:
        if token.startswith("#"):
            continue
        if token == "}":
            if words or not stack:
                raise ValueError
            current = stack.pop()
        elif token in (";", "{"):
            if not words or len(stack) > 16:
                raise ValueError
            block = [] if token == "{" else None
            current.append((words, block))
            words = []
            if block is not None:
                stack.append(current)
                current = block
        elif token[0] in ("'", '"'):
            if len(token) < 2:
                raise ValueError
            words.append(token[1:-1])
        else:
            words.append(token)
    if stack or words:
        raise ValueError
    return root


def route(text, *, details=False):
    root = directives(text)
    http = [block for words, block in root if words == ["http"]]
    if len(http) > 1 or (http and not http[0]):
        raise ValueError
    scope = http[0] if http else root
    routes, ports = [], set()
    for words, block in scope:
        if words != ["server"] or block is None:
            continue
        listens = [args[1:] for args, _ in block if args[0] == "listen"]
        ipv4 = [args for args in listens if args and not args[0].startswith("[::]:")]
        if len(ipv4) != 1:
            raise ValueError
        addr = re.fullmatch(r"(?:(?:127\.0\.0\.1|0\.0\.0\.0|\*):)?(\d+)", ipv4[0][0])
        if not addr or int(addr[1]) in ports:
            raise ValueError
        port, tls = int(addr[1]), "ssl" in ipv4[0]
        if sum(a[0] == "location" and a[-1] == "/" for a,_ in block) > 1:
            raise ValueError
        ports.add(port)
        for args in listens:
            if (not args or ("ssl" in args) != tls or set(args) & {"udp","quic","proxy_protocol"} or
                    (args != ipv4[0] and args[0] != f"[::]:{port}")):
                raise ValueError
        for args, body in block:
            if args[0] != "location":
                if body is not None or args[0] in ("rewrite", "try_files", "error_page", "proxy_pass"):
                    raise ValueError
                continue
            if (body is None or not re.fullmatch(r"/[\w./-]*", args[-1])
                    or args[1:-1] not in ([], ["="], ["^~"]) or any(child is not None for _,child in body)):
                raise ValueError
            if args[-1] != "/" and not (any(a[0] == "proxy_pass" for a,_ in body)
                    and re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/){0,3}(?:healthz?|readyz?|livez?|status)", args[-1])):
                # Статика и локальные ответы не должны вести к другому приложению.
                if any(a[0].endswith("_pass") or a[0] in ("rewrite","try_files","error_page") for a,_ in body):
                    raise ValueError
                continue
            if any(a[0] == "return" for a,_ in block):
                raise ValueError
            proxies = [a for a,_ in body if a[0] == "proxy_pass"]
            if not proxies:
                continue
            if (len(proxies) != 1 or len(proxies[0]) != 2 or
                    any(a[0] in ("rewrite","return","try_files","error_page") for a,_ in body)):
                raise ValueError
            proxy = re.fullmatch(r"http://(unix:/[\w./-]+:?|[\w.:-]+)/?", proxies[0][1])
            if not proxy:
                raise ValueError
            if args[-1] != "/" and proxies[0][1].endswith("/"):
                raise ValueError
            routes.append((port, tls, proxy[1], args[-1]))
    if len(routes) != 1:
        raise ValueError
    port, tls, destination, path = routes[0]
    if re.fullmatch(r"[\w-]+", destination):
        blocks = [b for a,b in scope if a == ["upstream",destination]]
        if len(blocks) != 1 or not blocks[0]:
            raise ValueError
        servers = [a for a,_ in blocks[0] if a[0] == "server"]
        if (len(servers) != 1 or len(servers[0]) != 2 or
                any(b is not None or a[0] not in ("server","keepalive","keepalive_timeout","keepalive_requests")
                    for a,b in blocks[0])):
            raise ValueError
        destination = servers[0][1]
    if destination.startswith("unix:"):
        socket = destination[5:].rstrip(":")
        if not re.fullmatch(r"/(?:run|var/run|srv|opt)/[\w./-]+\.sock", socket) or ".." in socket:
            raise ValueError
        return (port, tls, socket, path) if details else (port, tls, socket)
    addr = re.fullmatch(r"(?:127\.0\.0\.1|localhost):(\d+)", destination)
    if not addr or not 1024 <= int(addr[1]) <= 65535:
        raise ValueError
    return (port, tls, int(addr[1]), path) if details else (port, tls, int(addr[1]))


def self_signed(text):
    """Разрешаем локальную диагностику без доверенного CA только для самоподписанного сертификата."""
    paths = re.findall(r"\bssl_certificate\s+(/[a-zA-Z0-9_./-]+)\s*;", text)
    if len(paths) != 1:
        return False
    try:
        path = str(trusted_file(paths[0], "/"))
        cert = run(["/usr/bin/openssl", "x509", "-in", path, "-noout", "-issuer", "-subject"])
        issuer, subject = cert.splitlines()
        if issuer.partition("=")[2] != subject.partition("=")[2]:
            return False
        run(["/usr/bin/openssl", "verify", "-check_ss_sig", "-CAfile", path, path])
        return True
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def supervisor():
    ctl = ["/usr/bin/supervisorctl"]
    pid = int(run(ctl + ["pid"]).strip())
    argv = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
    path = argv[argv.index("-c")+1] if "-c" in argv else next(
        p for p in ("/etc/supervisord.conf", "/etc/supervisor/supervisord.conf") if Path(p).is_file())
    # Supervisor не применяет изменённые файлы автоматически. Не доверяем
    # конфигурации, которая могла разойтись с уже загруженной.
    ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19])
    started = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME) + ticks/os.sysconf("SC_CLK_TCK")

    def loaded(file):
        if Path(file).stat().st_mtime > started:
            raise ValueError
        return read(file, "/etc")

    parser = configparser.RawConfigParser(strict=True, inline_comment_prefixes=(";",))
    text = loaded(path)
    parser.read_string(text)
    seen = set(parser.sections())
    for pattern in parser.get("include", "files", fallback="").split():
        for file in sorted(glob.glob(os.path.join(os.path.dirname(path), pattern))):
            part = loaded(file)
            extra = configparser.RawConfigParser()
            extra.read_string(part)
            if seen.intersection(extra.sections()):
                raise ValueError
            seen.update(extra.sections())
            parser.read_string(part)
            text += "\n" + part
    for section in parser.sections():
        if section.startswith("program:"):
            name = section[8:]
            item = parser[section]
            if item.get("numprocs","1") != "1" or item.get("process_name","%(program_name)s") != "%(program_name)s":
                continue
            yield ("supervisor",name,[name],item.get("command",""),item.get("user",""),
                   item.get("directory",""),digest(text),0)


def systemd(port):
    ctl = ["/usr/bin/systemctl", "--no-pager"]
    files = run(ctl+["list-unit-files","--type=service","--no-legend"])
    names = sorted({line.split()[0] for line in files.splitlines() if line and
                    re.fullmatch(r"[a-zA-Z][\w-]*\.service", line.split()[0])})
    if not names or len(names) > 1500:
        raise ValueError
    props = "Id,Names,LoadState,NeedDaemonReload,MainPID,User,WorkingDirectory,ExecStart,FragmentPath,DropInPaths"
    data = run(ctl+["show","--all","--property="+props,"--",*names])
    known = set()
    for block in data.strip().split("\n\n"):
        item = dict(line.split("=",1) for line in block.splitlines() if "=" in line)
        unit = item.get("Id","")
        if unit in known or unit not in names or item.get("NeedDaemonReload") != "no" or item.get("LoadState") != "loaded":
            continue
        known.add(unit)
        aliases = [a[:-8] for a in item["Names"].split() if a.endswith(".service")]
        if len(aliases) != len(item["Names"].split()):
            continue
        commands = re.findall(r"argv\[\]=([^;]+);",item.get("ExecStart",""))
        paths = re.findall(r"\bpath=([^; ]+)", item.get("ExecStart",""))
        if len(commands) != 1 or len(paths) != 1 or commands[0].split()[:1] != paths:
            continue
        if not launcher(commands[0], port):
            continue
        files = [item["FragmentPath"], *item.get("DropInPaths","").split()]
        if Path(files[0]).name != unit:
            raise ValueError
        config = "\n".join(read(f,"/") for f in files)
        yield ("systemd",unit[:-8],sorted(aliases),commands[0],item["User"],item["WorkingDirectory"],
               digest(config),int(item["MainPID"]))


def launcher(command, port):
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv or not os.path.isabs(argv[0]):
        return None
    binary = os.path.basename(argv[0])
    if binary == "nginx" and argv[0] == "/usr/sbin/nginx" and not any(x.startswith("-c") for x in argv[1:]):
        return binary
    if binary in ("node", "java"):
        # Только прямой запуск файла приложения, без eval, shell и загрузчиков.
        if not isinstance(port, int):
            return None
        if binary == "node":
            if (len(argv) < 3 or argv[1].startswith("-") or ".." in argv[1] or not re.fullmatch(r"[\w./-]+\.(?:js|cjs|mjs)", argv[1])
                    or argv[2:] not in ([f"--listen=127.0.0.1:{port}"],
                                       ["--host", "127.0.0.1", "--port", str(port)],
                                       ["--port", str(port)])):
                return None
        elif (len(argv) != 5 or argv[1] != "-jar" or ".." in argv[2] or not re.fullmatch(r"[\w./-]+\.jar", argv[2])
              or sorted(argv[3:]) != ["--server.address=127.0.0.1", f"--server.port={port}"]):
            return None
        return binary
    if binary in ("python","python3") and argv[1:2] == ["-m"] and len(argv)>2:
        binary = argv[2]
    if binary not in ("uvicorn","gunicorn","hypercorn","daphne","waitress-serve"):
        return None
    # Сопоставляем отдельные аргументы, а не произвольное вхождение порта.
    binds = []
    for i, arg in enumerate(argv):
        key, sep, value = arg.partition("=")
        if key not in ("--host", "--port", "--bind", "-b", "--listen", "--uds"):
            continue
        if not sep:
            if i+1 == len(argv):
                return None
            value = argv[i+1]
        if key == "--host":
            if value not in ("localhost", "127.0.0.1", "0.0.0.0"):
                return None
        elif key == "--uds":
            binds.append("unix:" + value)
        else:
            binds.append(value)
    if len(binds) != 1:
        return None
    if isinstance(port, str):
        return binary if binds[0] == "unix:" + port else None
    if re.fullmatch(r"(?:(?:localhost|127\.0\.0\.1|0\.0\.0\.0):)?" + str(port), binds[0]):
        return binary
    return None


def listener(port, pid, uid, *, proxy=False):
    if isinstance(port, str):
        lines = run(["/usr/bin/ss", "-H", "-lxnp"], uid).splitlines()
        sockets = [line for line in lines if line.split()[4:5] == [port]]
    else:
        args = ["/usr/bin/ss", "-H", "-ltnp", "sport", "=", ":"+str(port)]
        sockets = run(args, uid).splitlines()
    if not pid:
        return not sockets
    if proxy and len(sockets) == 2:
        endpoints = {line.split()[3] for line in sockets}
        return (all(f"pid={pid}," in line for line in sockets) and
                f"[::]:{port}" in endpoints and
                bool(endpoints & {f"127.0.0.1:{port}", f"0.0.0.0:{port}"}))
    if len(sockets) != 1 or f"pid={pid}," not in sockets[0]:
        return False
    if isinstance(port, str):
        return True
    return sockets[0].split()[3] in {f"127.0.0.1:{port}", f"0.0.0.0:{port}", f"*:{port}"}


def collect():
    text = nginx()
    front, tls, port, path = route(text, details=True)
    if sys.argv[1:] == ["route"]:
        return dict(front=front, tls=tls, port=port, path=path, self_signed=tls and self_signed(text))
    candidates = []
    units = []
    if Path("/usr/bin/supervisorctl").exists() and any(
            Path(p).exists() for p in ("/etc/supervisor/supervisord.conf", "/etc/supervisord.conf")):
        units.extend(supervisor())
    if Path("/run/systemd/system").is_dir():
        units.extend(systemd(port))
    for manager,name,aliases,command,user,directory,conf,pid in units:
        binary = launcher(command,port)
        if not binary or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,62}",name):
            continue
        proxy = binary == "nginx"
        if proxy != (name == "nginx"):
            continue
        if not proxy and (not user or not os.path.isabs(directory) or not Path(directory).is_dir()):
            continue
        if not proxy and (not re.fullmatch(r"/[A-Za-z0-9_./-]{1,180}", directory)
                          or ".." in directory or directory == "/"):
            continue
        executable = trusted_file(shlex.split(command)[0], "/")
        if not os.access(executable, os.X_OK):
            continue
        module = shlex.split(command)[1:2] == ["-m"]
        if executable.name != binary and not (module and re.fullmatch(r"python3(?:[.]\d+)?", executable.name)):
            continue
        uid = 0 if proxy else pwd.getpwnam(user).pw_uid
        if not proxy and not uid:
            continue
        if manager == "supervisor":
            pid = int(run(["/usr/bin/supervisorctl","pid",name]).strip() or "0")
        artifact = None
        if binary in ("node", "java"):
            argv = shlex.split(command)
            base = Path(directory).resolve(strict=True)
            entry = base / argv[1 if binary == "node" else 2]
            source = trusted_file(entry, base)
            if entry != source or base != Path(directory):
                raise ValueError
            if source.suffix not in ((".js", ".cjs", ".mjs") if binary == "node" else (".jar",)):
                raise ValueError
            if pid and (run(["/usr/bin/readlink", f"/proc/{pid}/exe"], uid).strip() != str(executable) or
                        Path(f"/proc/{pid}").stat().st_uid != uid):
                raise ValueError
            if source.stat().st_size > 128*1024**2:
                raise ValueError
            artifact = [str(source), hashlib.sha256(source.read_bytes()).hexdigest()]
        st = executable.stat()
        config = digest(json.dumps([text,conf,command,directory,user,aliases,uid,
                                    str(executable),st.st_ino,st.st_mtime_ns,artifact]))
        candidates.append(dict(manager=manager,name=name,aliases=aliases,launcher=binary,
                               config=config, pid=pid, owns=listener(front if proxy else port,pid,uid,proxy=proxy),
                               uid=uid, directory="" if proxy else directory))
    return dict(front=front, tls=tls, path=path, self_signed=tls and self_signed(text), port=port, candidates=candidates)


if __name__ == "__main__":
    try:
        print(json.dumps(collect()))
    except Exception:
        print("{}")
