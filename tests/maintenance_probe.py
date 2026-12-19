"""Hold a DNAT tuple inside linux_namespace.sh while its target changes state."""
import socket
import sys
import time
from pathlib import Path

directory = Path(sys.argv[1])


def apply(state):
    (directory / f'ready-{state}').touch()
    for _ in range(150):
        if (directory / f'applied-{state}').exists():
            return
        time.sleep(0.05)
    raise TimeoutError(state)


def answered(sock):
    sock.settimeout(0.6)
    sock.sendto(b'probe', ('192.0.2.10', 28461))
    try:
        return sock.recv(128) == b'udp:probe'
    except (TimeoutError, ConnectionRefusedError):
        return False


with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as held:
    assert answered(held)
    apply('da')
    assert answered(held)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
        assert not answered(fresh)
    apply('oa')
    assert not answered(held)
    apply('ad')
    assert answered(held)
