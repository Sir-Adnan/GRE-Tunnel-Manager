"""Run inside a network namespace with the selected frpc/frps on PATH."""
import contextlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from urllib.request import build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parents[1]
RENDER = """source ./gre.sh
P_NAME=lab P_ROLE=$1 P_HOST=127.0.0.1 P_CONTROL=27400 P_PUBLIC=27401
P_LOCAL_IP=127.0.0.1 P_LOCAL_PORT=27402 P_PROTO=both P_TRANSPORT=$2
P_MUX=true P_TOKEN=abcdefghijklm0123456789abcdefgh P_GROUP=lab P_OPTIONS=$3
P_INTERNAL=27405 P_GATEWAY_CERT=$4/server.pem P_TLS_CA=$4/ca.crt
if [[ $P_ROLE == gateway ]]; then gtm_wss_haproxy_render; else gtm_frp_render; fi
"""


def echo(sock, udp):
    while True:
        try:
            if udp:
                data, address = sock.recvfrom(4096)
                sock.sendto(data, address)
            else:
                client, _ = sock.accept()
                with client:
                    client.sendall(client.recv(4096))
        except OSError:
            return


def relay(transport, wire):
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
        if transport == "wss":
            directory = Path(temp)
            key, crt = directory / "key.pem", directory / "ca.crt"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-days", "1", "-keyout", key, "-out", crt], check=True, stderr=subprocess.DEVNULL)
            (directory / "server.pem").write_bytes(crt.read_bytes() + key.read_bytes())
            config = directory / "gateway.cfg"
            config.write_bytes(subprocess.check_output(
                ["bash", "-ec", RENDER, "render", "gateway", transport, "-", temp], cwd=ROOT))
            gateway = stack.enter_context(subprocess.Popen(["haproxy", "-db", "-f", config],
                                                           stdout=subprocess.DEVNULL))
            stack.callback(gateway.kill)
        for binary, role, options in [
            ("frps", "entrance", "auto:27403"),
            ("frpc", "destination", wire + ":27404"),
        ]:
            conf = Path(temp) / (binary + ".toml")
            conf.write_bytes(subprocess.check_output(
                ["bash", "-ec", RENDER, "render", role, transport, options, temp], cwd=ROOT))
            subprocess.run([binary, "verify", "-c", conf], check=True, stdout=subprocess.DEVNULL)
            proc = stack.enter_context(subprocess.Popen(
                [binary, "-c", conf], stdout=subprocess.DEVNULL))
            stack.callback(proc.kill)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(binary + " exited")
                try:
                    with build_opener(ProxyHandler({})).open(
                            "http://127.0.0.1:" + options.split(":")[1] + "/metrics", timeout=1) as res:
                        assert res.status == 200 and res.read(32)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("metrics unavailable")
        for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
            for _ in range(30):
                try:
                    with socket.socket(socket.AF_INET, kind) as s:
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", 27401))
                        payload = os.urandom(128)
                        s.sendall(payload)
                        if s.recv(4096) == payload:
                            break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError((transport, wire, kind))
        print("PASS", transport, wire, "TCP + UDP, both metrics endpoints", flush=True)


if __name__ == "__main__":
    assert [row.split(":")[1].strip() for row in subprocess.check_output(
        ["ip", "-o", "link", "show", "up"], text=True).splitlines()] == ["lo"], "use an isolated network namespace"
    for binary in ["frpc", "frps"]:
        assert subprocess.check_output([binary, "--version"]).strip() == b"0.72.1"
    with contextlib.ExitStack() as stack:
        for udp in [True, False]:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
            sock.bind(("127.0.0.1", 27402))
            if not udp:
                sock.listen()
            threading.Thread(target=echo, args=(sock, udp), daemon=True).start()
        for mode in ["tcp", "websocket", "quic", "kcp", "wss"]:
            for version in ["auto", "v1", "v2"]:
                relay(mode, version)
