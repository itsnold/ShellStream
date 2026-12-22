"""Minimal HTTP server for delivering the encrypted SSP1 payload."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional, TextIO
from urllib.parse import urlsplit

from .model import ConfigError, parse_header_arg


class PayloadHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        payload: bytes,
        route: str,
        required_header: Optional[tuple[str, str]] = None,
        quiet: bool = False,
        log_stream: Optional[TextIO] = None,
    ) -> None:
        super().__init__(server_address, handler)
        self.payload = payload
        self.route = route
        self.required_header = required_header
        self.quiet = quiet
        self.log_stream = log_stream or sys.stdout


class PayloadHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Static"
    sys_version = ""

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _write_log(self, status: int, extra: str = "") -> None:
        server = self.server
        assert isinstance(server, PayloadHTTPServer)
        if server.quiet:
            return
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        path = self.path.replace("\r", "\\r").replace("\n", "\\n")
        user_agent = self.headers.get("User-Agent", "-")
        suffix = f" {extra}" if extra else ""
        print(
            f"[{stamp}] {self.client_address[0]} {self.command} {path} "
            f"-> {status}{suffix} ua={user_agent}",
            file=server.log_stream,
            flush=True,
        )

    def _not_found(self, send_body: bool) -> None:
        body = b"Not Found\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if send_body:
            self.wfile.write(body)
        self._write_log(404)

    def _authorized(self) -> bool:
        server = self.server
        assert isinstance(server, PayloadHTTPServer)
        if server.required_header is None:
            return True
        name, expected = server.required_header
        supplied = self.headers.get(name)
        if supplied is None:
            return False
        return hmac.compare_digest(
            supplied.encode("utf-8", "surrogateescape"),
            expected.encode("utf-8", "surrogateescape"),
        )

    def _serve(self, send_body: bool) -> None:
        server = self.server
        assert isinstance(server, PayloadHTTPServer)
        route_path = urlsplit(self.path).path
        if route_path != server.route or not self._authorized():
            self._not_found(send_body)
            return

        payload = server.payload
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if send_body:
            self.wfile.write(payload)
        self._write_log(200, f"bytes={len(payload)}")

    def do_GET(self) -> None:  # noqa: N802
        self._serve(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._serve(send_body=False)


def make_server(
    bind: str,
    port: int,
    route: str,
    payload: bytes,
    *,
    required_header: Optional[tuple[str, str]] = None,
    quiet: bool = False,
    log_stream: Optional[TextIO] = None,
) -> PayloadHTTPServer:
    if not route.startswith("/"):
        raise ValueError("route must start with '/'")
    if not payload:
        raise ValueError("payload must not be empty")
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return PayloadHTTPServer(
        (bind, port),
        PayloadHandler,
        payload=payload,
        route=route,
        required_header=required_header,
        quiet=quiet,
        log_stream=log_stream,
    )


def serve_payload(
    payload_path: str | Path,
    *,
    bind: str = "0.0.0.0",
    port: int = 8080,
    route: str = "/payload.bin",
    required_header: Optional[tuple[str, str]] = None,
    quiet: bool = False,
) -> None:
    path = Path(payload_path)
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise SystemExit(f"error: cannot read payload {path}: {exc}") from exc
    if not payload:
        raise SystemExit(f"error: payload file {path} is empty")

    try:
        server = make_server(
            bind,
            port,
            route,
            payload,
            required_header=required_header,
            quiet=quiet,
        )
    except OSError as exc:
        raise SystemExit(f"error: cannot bind {bind}:{port}: {exc}") from exc

    actual_port = server.server_address[1]
    digest = hashlib.sha256(payload).hexdigest()[:12]
    print(
        f"[*] Serving {len(payload)} bytes (sha256 {digest}...) at "
        f"http://{bind}:{actual_port}{route}",
        flush=True,
    )
    if required_header is not None:
        print(
            f"[*] Requiring header: {required_header[0]} (value hidden); "
            "other requests get 404",
            flush=True,
        )
    print(f"[*] Payload file: {path}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping server", flush=True)
    finally:
        server.server_close()


def add_serve_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--payload",
        default="dist/payload.bin",
        help="Encrypted payload file to serve (default: dist/payload.bin)",
    )
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address")
    parser.add_argument("--port", type=int, default=8080, help="Listen port")
    parser.add_argument(
        "--path", default="/payload.bin", help="URL path that serves the payload"
    )
    parser.add_argument(
        "--header",
        default="",
        metavar="NAME: VALUE",
        help="Require this request header; mismatches receive 404",
    )
    parser.add_argument("--quiet", action="store_true", help="Disable request logs")


def run_serve_args(args: argparse.Namespace) -> int:
    required_header = None
    if args.header:
        try:
            required_header = parse_header_arg(args.header)
        except ConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not args.path.startswith("/"):
        print("error: --path must start with '/'", file=sys.stderr)
        return 2
    if not 0 <= args.port <= 65535:
        print("error: --port must be between 0 and 65535", file=sys.stderr)
        return 2
    serve_payload(
        args.payload,
        bind=args.bind,
        port=args.port,
        route=args.path,
        required_header=required_header,
        quiet=args.quiet,
    )
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shellstream-serve",
        description="Serve an encrypted ShellStream payload with optional header auth.",
    )
    add_serve_arguments(parser)
    args = parser.parse_args(argv)
    return run_serve_args(args)
