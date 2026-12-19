"""Фиксированная диагностика для /usr/bin/python3 -I -S на сервере.

Не принимает параметров. В ответ не включаются аргументы команд, переменные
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


def route(text):
    # Один однозначный локальный маршрут. Не интерпретируем переменные и regex location.
    if len(re.findall(r"\bserver\s*\{", text)) != 1 or len(re.findall(r"\bproxy_pass\b", text)) != 1:
        raise ValueError
    listen = re.findall(r"\blisten\s+(?:127\.0\.0\.1:|0\.0\.0\.0:)?(\d+)([^;]*);", text)
    if len(re.findall(r"\blocation\s", text)) != 1:
        raise ValueError
    if len(listen) != 1 or len(re.findall(r"\blisten\s", text)) != 1:
        raise ValueError
    port, options = listen[0]
    loc = re.search(r"\blocation\s+/\s*\{([^{}]*)\}", text)
    proxy = loc and re.search(r"\bproxy_pass\s+http://(unix:/[\w./-]+:?|[\w.:-]+)/?\s*;", loc[1])
    if not proxy:
        raise ValueError
    destination = proxy[1]
    if re.fullmatch(r"[\w-]+", destination):
        blocks = re.findall(r"\bupstream\s+" + re.escape(destination) + r"\s*\{([^{}]*)\}", text)
        if len(blocks) != 1 or not re.fullmatch(r"\s*server\s+[\w./:-]+;\s*", blocks[0]):
            raise ValueError
        destination = blocks[0].strip().split()[1].rstrip(";")
    if destination.startswith("unix:"):
        socket = destination[5:].rstrip(":")
        if not re.fullmatch(r"/(?:run|var/run|srv|opt)/[\w./-]+\.sock", socket) or ".." in socket:
            raise ValueError
        return int(port), "ssl" in options.split(), socket
    addr = re.fullmatch(r"(?:127\.0\.0\.1|localhost):(\d+)", destination)
    if not addr or not 1024 <= int(addr[1]) <= 65535:
        raise ValueError
    return int(port), "ssl" in options.split(), int(addr[1])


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


def listener(port, pid, uid):
    if isinstance(port, str):
        lines = run(["/usr/bin/ss", "-H", "-lxnp"], uid).splitlines()
        sockets = [line for line in lines if line.split()[4:5] == [port]]
    else:
        args = ["/usr/bin/ss", "-H", "-ltnp", "sport", "=", ":"+str(port)]
        sockets = run(args, uid).splitlines()
    if not pid:
        return not sockets
    if len(sockets) != 1 or f"pid={pid}," not in sockets[0]:
        return False
    if isinstance(port, str):
        return True
    return sockets[0].split()[3] in {f"127.0.0.1:{port}", f"0.0.0.0:{port}", f"*:{port}"}


def collect():
    text = nginx()
    front, tls, port = route(text)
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
        st = executable.stat()
        config = digest(json.dumps([text,conf,command,directory,user,aliases,uid,
                                    str(executable),st.st_ino,st.st_mtime_ns]))
        candidates.append(dict(manager=manager,name=name,aliases=aliases,launcher=binary,
                               config=config, pid=pid, owns=listener(front if proxy else port,pid,uid),
                               uid=uid, directory="" if proxy else directory))
    return dict(front=front, tls=tls, self_signed=tls and self_signed(text), port=port, candidates=candidates)


if __name__ == "__main__":
    try:
        print(json.dumps(collect()))
    except Exception:
        print("{}")
