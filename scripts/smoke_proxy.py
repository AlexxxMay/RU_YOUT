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


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RuntimeError("unexpected EOF while reading proxy response")
        data += part
    return data


def recv_http_response_headers(sock):
    data = b""
    while not data.endswith(b"\r\n\r\n") and not data.endswith(b"\n\n"):
        part = sock.recv(1)
        if not part:
            raise RuntimeError("unexpected EOF in HTTP CONNECT response")
        data += part
        if len(data) > 16384:
            raise RuntimeError("oversized HTTP CONNECT response")
    return data


def coalesced_request(scheme, proxy_port, target_port, cert, initial_split=0):
    """Send CONNECT and the first TLS bytes without waiting between them."""
    context = ssl.create_default_context()
    context.load_verify_locations(cert)
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    client_hello = outgoing.read()
    if not client_hello:
        raise RuntimeError("TLS client did not produce a ClientHello")

    raw = socket.create_connection((LOOPBACK, proxy_port), timeout=5)
    raw.settimeout(5)
    try:
        if scheme == "socks5h":
            raw.sendall(b"\x05\x01\x00")
            if recv_exact(raw, 2) != b"\x05\x00":
                raise RuntimeError("SOCKS5 negotiation failed")
            connect = (b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK)
                       + target_port.to_bytes(2, "big"))
        else:
            connect = (f"CONNECT {LOOPBACK}:{target_port} HTTP/1.1\r\n"
                       f"Host: {LOOPBACK}:{target_port}\r\n\r\n").encode()

        first = client_hello[:initial_split] if initial_split else client_hello
        raw.sendall(connect + first)
        if scheme == "socks5h":
            response = recv_exact(raw, 10)
            if response[1] != 0:
                raise RuntimeError(f"SOCKS5 CONNECT failed: {response.hex()}")
        else:
            response = recv_http_response_headers(raw)
            if not response.startswith(b"HTTP/1.1 200"):
                raise RuntimeError(f"HTTP CONNECT failed: {response!r}")
        if initial_split and first != client_hello:
            raw.sendall(client_hello[len(first):])

        def flush_outgoing():
            data = outgoing.read()
            if data:
                raw.sendall(data)

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = raw.recv(65536)
                if not data:
                    raise RuntimeError("EOF during coalesced TLS handshake")
                incoming.write(data)
            flush_outgoing()
        flush_outgoing()
        tls.write(b"GET /probe HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Connection: close\r\n\r\n")
        flush_outgoing()
        response = b""
        while True:
            try:
                part = tls.read(4096)
                if not part:
                    break
                response += part
            except ssl.SSLWantReadError:
                part = raw.recv(65536)
                if not part:
                    break
                incoming.write(part)
            except ssl.SSLZeroReturn:
                break
            flush_outgoing()
        if not response.endswith(PAYLOAD):
            raise RuntimeError("unexpected response through coalesced CONNECT")
    finally:
        raw.close()


def auto_reconnect_request(engine, proxy_port, target_port, cert, directory):
    """A reconnect must not inject a second HTTP CONNECT response into TLS."""
    log = directory / "auto-reconnect.log"
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((LOOPBACK, 0))
    listener.listen(1)
    listener.settimeout(5)
    gate_port = listener.getsockname()[1]
    accepted = threading.Event()

    def reject_first_connection():
        try:
            conn, _ = listener.accept()
            accepted.set()
            conn.settimeout(5)
            try:
                # Wait for ClientHello, then return a fatal TLS alert.  The
                # engine must suppress this alert and try the next group.
                conn.recv(65536)
                conn.sendall(b"\x15\x03\x03\x00\x02\x02\x46")
                time.sleep(0.05)
            finally:
                conn.close()
        except OSError:
            pass
        finally:
            listener.close()

    gate = threading.Thread(target=reject_first_connection, daemon=True)
    gate.start()
    args = [
        "--proto=t,h", "--connect-to", f"tcp://{LOOPBACK}:{gate_port}",
        "--auto=s", "--auto-mode=o,s", "--split", "1+s", "-x", "1",
    ]
    try:
        with engine_process(engine, proxy_port, log, args) as child:
            wait_until_ready(child, proxy_port)
            coalesced_request("http", proxy_port, target_port, cert)
    except Exception:
        if log.exists():
            print(log.read_text(errors="replace"), flush=True)
        raise
    finally:
        listener.close()
        gate.join(timeout=6)
    if not accepted.is_set():
        raise RuntimeError("auto-reconnect gate did not receive the first connection")
    report = log.read_text(errors="replace")
    if "save: ip=" not in report or "desync TCP: group=1" not in report:
        raise RuntimeError(f"auto-reconnect did not select the second group:\n{report}")


def run(engine, directory, engine_args):
    log = directory / "engine.log"
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    config = directory / "openssl.cnf"
    config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                      "[dn]\nCN=RU_YOUT smoke test\n[ext]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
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
                        if attempt == 0:
                            coalesced_request(scheme, proxy_port, fixture.server_port, cert)
                            if scheme == "socks5h":
                                coalesced_request(scheme, proxy_port, fixture.server_port, cert,
                                                  initial_split=100)
                print(f"Attempt {attempt + 1}: HTTPS via CONNECT and SOCKS5; "
                      "coalesced payload preserved; SIGTERM released port")
            ipv4_log = directory / "ipv4.log"
            with engine_process(engine, proxy_port, ipv4_log, [*engine_args, "-X", "-x", "1"]) as child:
                wait_until_ready(child, proxy_port)
                for scheme in ("http", "socks5h"):
                    request(scheme, proxy_port, fixture.server_port, cert)
            report = ipv4_log.read_text(errors="replace")
            if report.count("proxy: outbound TCP socket AF_INET\n") < 2 or "socket AF_INET6" in report:
                raise RuntimeError(f"IPv4-only mode did not use native IPv4 for both protocols:\n{report}")
            print("IPv4-only mode: native AF_INET verified for both CONNECT and SOCKS5")
            auto_reconnect_request(engine, proxy_port, fixture.server_port, cert, directory)
            print("Auto-reconnect: second group preserved the TLS stream without a duplicate HTTP response")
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
