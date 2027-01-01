#!/usr/bin/env python3
"""Exercise buffered TLS/HTTP requests through the real bundled proxy.

The fixture is loopback-only.  ClientHello is sent in small TCP writes and,
in the second case, as multiple TLS records with SNI crossing a record border.
"""

import argparse
import http.server
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time

LOOPBACK = "127.0.0.1"
PAYLOAD = b"RU_YOUT fragmented request smoke test"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *args):
        pass


def recv_exact(sock, size):
    result = b""
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise RuntimeError("unexpected EOF")
        result += part
    return result


def free_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def wait_until_ready(child, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and child.poll() is None:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"proxy did not start; status={child.poll()}")


def socks_connect(proxy_port, target_port):
    raw = socket.create_connection((LOOPBACK, proxy_port), timeout=10)
    raw.settimeout(10)
    raw.sendall(b"\x05\x01\x00")
    if recv_exact(raw, 2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 negotiation failed")
    host = b"localhost"
    raw.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                + target_port.to_bytes(2, "big"))
    response = recv_exact(raw, 10)
    if response[1] != 0:
        raise RuntimeError(f"SOCKS5 CONNECT failed: {response.hex()}")
    return raw


def split_client_hello(client_hello, host):
    """Put the handshake in two records, splitting the SNI itself."""
    if not client_hello or client_hello[0] != 0x16:
        raise RuntimeError("unexpected ClientHello record")
    handshake = client_hello[5:]
    host_offset = handshake.find(host)
    if host_offset < 0:
        raise RuntimeError("SNI not found in generated ClientHello")
    cut = host_offset + 5

    def record(payload):
        return (bytes([0x16]) + client_hello[1:3]
                + len(payload).to_bytes(2, "big") + payload)

    return record(handshake[:cut]) + record(handshake[cut:])


def tls_request(proxy_port, target_port, cert, fragmented_records):
    raw = socks_connect(proxy_port, target_port)
    try:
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
        if fragmented_records:
            client_hello = split_client_hello(client_hello, b"localhost")

        # Small writes make the proxy observe TCP fragmentation as well as
        # fragmentation at the TLS record layer.
        for offset in range(0, len(client_hello), 3):
            raw.sendall(client_hello[offset:offset + 3])
            time.sleep(0.001)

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
                    raise RuntimeError("EOF during TLS handshake")
                incoming.write(data)
            flush_outgoing()
        flush_outgoing()

        tls.write(b"GET /probe HTTP/1.1\r\nHost: localhost\r\n"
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
            raise RuntimeError(f"unexpected HTTPS response: {response[-200:]!r}")
    finally:
        raw.close()


def plain_http_request(proxy_port, target_port):
    raw = socks_connect(proxy_port, target_port)
    try:
        request = (b"GET /probe HTTP/1.1\r\nHost: localhost\r\n"
                   b"Connection: close\r\n\r\n")
        for offset in range(0, len(request), 2):
            raw.sendall(request[offset:offset + 2])
            time.sleep(0.001)
        response = b""
        while True:
            part = raw.recv(4096)
            if not part:
                break
            response += part
        if not response.endswith(PAYLOAD):
            raise RuntimeError(f"unexpected HTTP response: {response[-200:]!r}")
    finally:
        raw.close()


def run(engine, directory):
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    config = directory / "openssl.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
        "[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n"
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-days", "1", "-config", str(config), "-keyout", str(key),
         "-out", str(cert)],
        check=True, capture_output=True, timeout=15,
    )
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(cert, key)

    https = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
    https.socket = tls_context.wrap_socket(https.socket, server_side=True)
    plain = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
    https_thread = threading.Thread(target=https.serve_forever, daemon=True)
    plain_thread = threading.Thread(target=plain.serve_forever, daemon=True)
    https_thread.start()
    plain_thread.start()
    proxy_port = free_port()
    log = directory / "engine.log"
    engine_args = [
        str(engine), "-i", f"socks://{LOOPBACK}", "-i", f"http://{LOOPBACK}",
        "-p", str(proxy_port), "-X", "-x", "2", "--proto=t,h",
        # The first group must not capture localhost before the buffered SNI
        # is available. The second group is the expected host-specific one.
        "--hosts", ":other.invalid", "--split", "1+s", "-A", "n",
        "--hosts", ":localhost", "--split", "1+s",
        "--tlsrec", "1+s", "--tlsrec", "3+s",
    ]
    try:
        with log.open("wb") as output:
            child = subprocess.Popen(
                engine_args, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT,
            )
            try:
                wait_until_ready(child, proxy_port)
                tls_request(proxy_port, https.server_port, cert, False)
                print("PASS: TCP-fragmented ClientHello")
                tls_request(proxy_port, https.server_port, cert, True)
                print("PASS: multi-record ClientHello with SNI across records")
                plain_http_request(proxy_port, plain.server_port)
                print("PASS: fragmented HTTP request")
                log_text = log.read_text(errors="replace")
                if "desync TCP: group=1" not in log_text:
                    raise RuntimeError("buffered SNI selected the wrong host group")
                print("PASS: host-specific group selected after buffered SNI")
                if "tlsrec cancel:" in log_text or "tlsrec error:" in log_text:
                    raise RuntimeError("a repeated tlsrec transformation was cancelled")
                if log_text.count("tlsrec: pos=") < 4:
                    raise RuntimeError("both tlsrec operations did not run for both TLS requests")
                print("PASS: repeated tlsrec preserves multi-record SNI offsets")
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=3)

        # A tlsrec offset beyond the first record must be a safe no-op, not
        # a five-byte length increase on an already fragmented ClientHello.
        guard_args = [
            str(engine), "-i", f"socks://{LOOPBACK}", "-i", f"http://{LOOPBACK}",
            "-p", str(proxy_port), "-X", "-x", "1", "--proto=t,h",
            "--tlsrec", "200",
        ]
        with log.open("ab", buffering=0) as output:
            child = subprocess.Popen(
                guard_args, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT,
            )
            try:
                wait_until_ready(child, proxy_port)
                tls_request(proxy_port, https.server_port, cert, True)
                if "tlsrec error: pos=200" not in log.read_text(errors="replace"):
                    raise RuntimeError("out-of-record tlsrec was not rejected")
                print("PASS: out-of-record tlsrec preserves the TLS stream")
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=3)
    except Exception:
        if log.exists():
            print(log.read_text(errors="replace"), flush=True)
        raise
    finally:
        https.shutdown()
        plain.shutdown()
        https_thread.join(timeout=3)
        plain_thread.join(timeout=3)
        https.server_close()
        plain.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=pathlib.Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ru-yout-fragmented-") as tmp:
        try:
            run(args.engine.resolve(), pathlib.Path(tmp))
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Fragmented proxy smoke test failed: {error}\n")
