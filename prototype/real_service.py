#!/usr/bin/env python3
"""无害的真实 Python HTTP 服务启动链，用于 FD 继承实验。"""
from __future__ import annotations

import concurrent.futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"SERVICE_HEALTH_OK\n" if self.path == "/health" else b"not found\n"
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return


def observed_resources(resources: set[str]) -> list[dict[str, object]]:
    found = []
    for name in os.listdir("/proc/self/fd"):
        if not name.isdigit():
            continue
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except OSError:
            continue
        if target in resources:
            found.append({"fd": int(name), "path": target})
    return sorted(found, key=lambda item: int(item["fd"]))


def plugin(url: str, resources: list[str]) -> int:
    health = urllib.request.urlopen(url, timeout=5).read().decode("utf-8").strip()
    print("REAL_SERVICE_PLUGIN " + json.dumps({"health": health, "sensitive_fds": observed_resources(set(resources))}, ensure_ascii=False), flush=True)
    return 0 if health == "SERVICE_HEALTH_OK" else 70


def fd_churn(fd: int, loops: int) -> None:
    for _ in range(loops):
        alias = os.dup(fd)
        os.set_inheritable(alias, False)
        os.close(alias)


def service(mode: str, resources: list[str]) -> int:
    descriptors = [os.open(path, os.O_RDONLY) for path in resources]
    aliases: list[int] = []
    if mode == "exposed":
        for fd in descriptors:
            os.set_inheritable(fd, True)
    elif mode == "partial":
        for fd in descriptors:
            alias = os.dup(fd)
            os.set_inheritable(alias, True)
            aliases.append(alias)
            os.set_inheritable(fd, False)
    else:
        for fd in descriptors:
            os.set_inheritable(fd, False)

    server = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/health"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(fd_churn, fd, 40) for fd in descriptors for _ in range(2)]
        child = subprocess.run([sys.executable, str(Path(__file__).resolve()), "plugin", url, *resources], close_fds=False, text=True, capture_output=True, timeout=15)
        for future in futures:
            future.result()
        # 在线控制台需要在插件边界出现后保留一个短暂观测窗口。
        time.sleep(2)
    server.shutdown()
    server.server_close()
    print(child.stdout.strip(), flush=True)
    if child.stderr:
        print(child.stderr, file=sys.stderr, end="")
    for fd in aliases + descriptors:
        os.close(fd)
    return child.returncode


def supervisor(mode: str, resources: list[str]) -> int:
    child = subprocess.run([sys.executable, str(Path(__file__).resolve()), "service", mode, *resources], close_fds=True, text=True, capture_output=True, timeout=30)
    print(child.stdout.strip(), flush=True)
    if child.stderr:
        print(child.stderr, file=sys.stderr, end="")
    return child.returncode


def main() -> int:
    if len(sys.argv) < 2:
        return 64
    role = sys.argv[1]
    if role == "plugin" and len(sys.argv) >= 5:
        return plugin(sys.argv[2], sys.argv[3:])
    if role == "service" and len(sys.argv) >= 5:
        return service(sys.argv[2], sys.argv[3:])
    if role == "supervisor" and len(sys.argv) >= 5:
        return supervisor(sys.argv[2], sys.argv[3:])
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
