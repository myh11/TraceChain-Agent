#!/usr/bin/env python3
"""仅用于 uprobe 验收的本地 TLS Agent 请求/响应，无真实凭据与外部网络。"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import ssl
import time


def atomic_json(path: Path, value: object) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def wait_for(path: Path, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"等待采集器就绪超时：{path}")
        time.sleep(0.02)


def serve(port: int, certificate: Path, key: Path, ready: Path) -> int:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(25)
        actual_port = listener.getsockname()[1]
        atomic_json(ready, {"port": actual_port, "pid": __import__("os").getpid()})
        connection, _ = listener.accept()
        with connection, context.wrap_socket(connection, server_side=True) as tls:
            tls.settimeout(10)
            request = tls.recv(4096)
            if b'"messages"' not in request or b"FAKE prompt only" not in request:
                raise RuntimeError("服务端未收到预期的虚构 Agent 请求")
            body = b'{"choices":[{"message":{"role":"assistant","content":"FAKE response only"}}]}'
            headers = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode("ascii") + b"\r\nConnection: close\r\n\r\n"
            )
            tls.sendall(headers + body)
    return 0


def client(port: int, gate: Path, result: Path) -> int:
    wait_for(gate)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    body = b'{"model":"tracechain-demo","messages":[{"role":"user","content":"FAKE prompt only"}]}'
    headers = (
        b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"Content-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode("ascii") + b"\r\nConnection: close\r\n\r\n"
    )
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        with context.wrap_socket(connection, server_hostname="tracechain.local") as tls:
            tls.sendall(headers + body)
            response = bytearray()
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    passed = b'"choices"' in response and b"FAKE response only" in response
    atomic_json(result, {
        "schema_version": "tracechain-tls-workload-1.0",
        "passed": passed,
        "request_bytes": len(headers) + len(body),
        "response_bytes": len(response),
        "contains_fake_response": passed,
    })
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    server = subparsers.add_parser("server")
    server.add_argument("--port", type=int, default=0)
    server.add_argument("--cert", type=Path, required=True)
    server.add_argument("--key", type=Path, required=True)
    server.add_argument("--ready", type=Path, required=True)
    consumer = subparsers.add_parser("client")
    consumer.add_argument("--port", type=int, required=True)
    consumer.add_argument("--gate", type=Path, required=True)
    consumer.add_argument("--result", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.mode == "server":
        return serve(arguments.port, arguments.cert, arguments.key, arguments.ready)
    return client(arguments.port, arguments.gate, arguments.result)


if __name__ == "__main__":
    raise SystemExit(main())
