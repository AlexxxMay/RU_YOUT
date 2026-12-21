#!/usr/bin/env python3
"""Verify the actual bundled proxy against a trusted, loopback-only HTTPS fixture."""

import argparse
import contextlib
import http.server
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time

PAYLOAD = b"RU_YOUT local proxy smoke test"
LOOPBACK = "127.0.0.1"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)


@contextlib.contextmanager
def engine_process(engine, port, log, engine_args):
    with log.open("ab", buffering=0) as output:
        child = subprocess.Popen(
            [engine, "-i", f"socks://{LOOPBACK}", "-i", f"http://{LOOPBACK}",
             "-p", str(port), *engine_args],
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
                    raise RuntimeError("Proxy did not stop after SIGTERM")


def wait_until_ready(child, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Proxy did not start on port {port}; status: {child.poll()}")


def request(scheme, proxy_port, target_port, cert):
    proxy = ["--noproxy", "*", "--proxy", ""] if scheme is None else [
        "--noproxy", "", "--proxy", f"{scheme}://{LOOPBACK}:{proxy_port}"]
    result = subprocess.run(
        ["curl", "-q", "--silent", "--show-error", "--fail", "--max-time", "5",
         "--cacert", str(cert), *proxy, f"https://{LOOPBACK}:{target_port}/probe"],
        check=True, stdout=subprocess.PIPE, timeout=7,
    )
    if result.stdout != PAYLOAD:
        raise RuntimeError(f"Unexpected HTTPS payload via {scheme}")


def run(engine, directory, engine_args):
    log = directory / "engine.log"
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    config = directory / "openssl.cnf"
    config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                      "[dn]\nCN=RU_YOUT smoke test\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=15)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler) as fixture:
        fixture.socket = tls.wrap_socket(fixture.socket, server_side=True)
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        try:
            # Hold the port while verifying that an occupied port is rejected.
            with socket.socket() as reserved:
                reserved.bind((LOOPBACK, 0))
                reserved.listen()
                proxy_port = reserved.getsockname()[1]
                with engine_process(engine, proxy_port, log, engine_args) as child:
                    if child.wait(timeout=5) == 0:
                        raise RuntimeError("Proxy unexpectedly accepted an occupied port")
            request(None, proxy_port, fixture.server_port, cert)
            for attempt in range(2):
                with engine_process(engine, proxy_port, log, engine_args) as child:
                    wait_until_ready(child, proxy_port)
                    for scheme in ("http", "socks5h"):
                        request(scheme, proxy_port, fixture.server_port, cert)
                print(f"Attempt {attempt + 1}: HTTPS via CONNECT and SOCKS5; SIGTERM released port")
            ipv4_log = directory / "ipv4.log"
            with engine_process(engine, proxy_port, ipv4_log, [*engine_args, "-X", "-x", "1"]) as child:
                wait_until_ready(child, proxy_port)
                for scheme in ("http", "socks5h"):
                    request(scheme, proxy_port, fixture.server_port, cert)
            report = ipv4_log.read_text(errors="replace")
            if report.count("proxy: outbound TCP socket AF_INET\n") < 2 or "socket AF_INET6" in report:
                raise RuntimeError(f"IPv4-only mode did not use native IPv4 for both protocols:\n{report}")
            print("IPv4-only mode: native AF_INET verified for both CONNECT and SOCKS5")
        except Exception:
            if log.exists():
                print(log.read_text(errors="replace"), flush=True)
            raise
        finally:
            fixture.shutdown()
            thread.join(timeout=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=pathlib.Path)
    parser.add_argument("engine_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ru-yout-smoke-") as tmp:
        try:
            run(args.engine.resolve(), pathlib.Path(tmp), args.engine_args)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Proxy smoke test failed: {error}\n")
