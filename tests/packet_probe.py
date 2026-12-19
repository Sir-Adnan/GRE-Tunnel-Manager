"""Tiny TCP/UDP echo probe used only inside isolated test namespaces."""
import os
import socket
import struct
import sys
import threading
import time


def receive_exact(sock, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size-len(chunks))
        if not chunk:
            raise EOFError('Peer closed before the expected response arrived')
        chunks.extend(chunk)
    return bytes(chunks)


def udp_server(family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', 28001))
        # A wildcard UDP socket must reply from the address actually hit by
        # DNAT, including a secondary address on the same backend device.
        ipv6 = family == socket.AF_INET6
        level = socket.IPPROTO_IPV6 if ipv6 else socket.IPPROTO_IP
        pktinfo = socket.IPV6_PKTINFO if ipv6 else getattr(socket, 'IP_PKTINFO', 8)
        sock.setsockopt(level, socket.IPV6_RECVPKTINFO if ipv6 else pktinfo, 1)
        while True:
            payload, ancillary, _, peer = sock.recvmsg(4096, socket.CMSG_SPACE(20))
            info = next(data for proto, kind, data in ancillary if (proto, kind) == (level, pktinfo))
            if not ipv6:
                info = struct.pack('=I4s4s', 0, info[8:12], bytes(4))
            sock.sendmsg([b'udp:' + payload], [(level, pktinfo, info)], 0, peer)


def tcp_connection(conn):
    with conn:
        conn.settimeout(4)
        try:
            while True:
                size = int.from_bytes(receive_exact(conn, 4), 'big')
                if size > 262144:
                    return
                conn.sendall(b'tcp:' + receive_exact(conn, size))
        except (EOFError, TimeoutError, ConnectionError):
            pass  # Health checks connect without sending application data.


if sys.argv[1] == 'mss':
    interface, target, maximum = sys.argv[2], socket.inet_aton(sys.argv[3]), int(sys.argv[4])
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003)) as sock:
        sock.bind((interface, 0))
        sock.settimeout(4)
        while True:
            packet = sock.recv(65535)
            if len(packet) < 40 or packet[0] >> 4 != 4:
                continue
            ip_size = (packet[0] & 15) * 4
            if packet[9] != 6 or packet[16:20] != target or not packet[ip_size+13] & 2:
                continue
            options = packet[ip_size+20:ip_size+(packet[ip_size+12] >> 4)*4]
            while options:
                kind = options[0]
                if kind == 0:
                    break
                if kind == 1:
                    options = options[1:]
                    continue
                length = options[1]
                if kind == 2 and length == 4:
                    mss = int.from_bytes(options[2:4], 'big')
                    assert 0 < mss <= maximum, (mss, maximum)
                    print(f'PASS: MSS {mss} <= {maximum} on {interface}')
                    sys.exit(0)
                assert length >= 2
                options = options[length:]
            raise AssertionError('No MSS on captured TCP SYN')
elif sys.argv[1] == 'hold':
    # One TCP connection: an echo, a pause in which the test injects a stray
    # segment, then a second echo on the same connection.
    host, port, pause = sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.connect((host, port))
        for round_ in (b'first', b'second'):
            sock.sendall(len(round_).to_bytes(4, 'big') + round_)
            assert receive_exact(sock, len(round_)+4) == b'tcp:' + round_
            if round_ == b'first':
                time.sleep(pause)
    print('PASS: a held TCP connection still answered after the pause.')
elif sys.argv[1] == 'stray':
    # Waits for the server's next data segment on one interface, then sends a
    # segment of the same flow one gigabyte beyond its sequence: over the upper
    # bound of the receiver's window, which connection tracking always marks
    # INVALID. (A segment below the window is ignored, not marked invalid.)
    interface, source, sport = sys.argv[2], socket.inet_aton(sys.argv[3]), int(sys.argv[4])
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003)) as capture:
        capture.bind((interface, 0))
        capture.settimeout(6)
        while True:
            packet = capture.recv(65535)
            if len(packet) < 40 or packet[0] >> 4 != 4:
                continue
            ip_size = (packet[0] & 15) * 4
            if packet[9] != 6 or packet[12:16] != source:
                continue
            tcp = packet[ip_size:]
            if int.from_bytes(tcp[0:2], 'big') != sport:
                continue
            length = int.from_bytes(packet[2:4], 'big') - ip_size - (tcp[12] >> 4) * 4
            if length <= 0:
                continue
            destination, dport = packet[16:20], int.from_bytes(tcp[2:4], 'big')
            seq, ack = int.from_bytes(tcp[4:8], 'big'), int.from_bytes(tcp[8:12], 'big')
            break
    payload = b'stray'
    header = struct.pack('!HHIIBBHHH', sport, dport, (seq + length + (1 << 30)) % (1 << 32), ack,
                         5 << 4, 0x18, 502, 0, 0) + payload
    pseudo = source + destination + struct.pack('!BBH', 0, 6, len(header))
    data = pseudo + header + (b'\0' if len(header) % 2 else b'')
    total = sum(int.from_bytes(data[i:i+2], 'big') for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    segment = header[:16] + struct.pack('!H', ~total & 0xffff) + header[18:]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as sock:
        sock.sendto(segment, (socket.inet_ntoa(destination), 0))
elif sys.argv[1] == 'whoami':
    # Answers every TCP connection with the source address it came from.
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', int(sys.argv[2])))
        sock.listen()
        while True:
            conn, peer = sock.accept()
            with conn:
                conn.sendall(peer[0].encode())
elif sys.argv[1] == 'ask':
    # Prints what a whoami server answers; fails when no answer comes back.
    with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=float(sys.argv[4]) if len(sys.argv) > 4 else 4) as sock:
        print(sock.recv(256).decode())
elif sys.argv[1] == 'server':
    def tcp_server(family):
        with socket.socket(family) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', 28001))
            sock.listen()
            while True:
                conn, peer = sock.accept()
                threading.Thread(target=tcp_connection, args=(conn,), daemon=True).start()

    threading.Thread(target=udp_server, daemon=True).start()
    if socket.has_ipv6 and os.path.exists('/proc/net/if_inet6'):
        # IPv6-only sockets beside the IPv4 ones; namespaces without IPv6 skip them.
        threading.Thread(target=udp_server, args=(socket.AF_INET6,), daemon=True).start()
        threading.Thread(target=tcp_server, args=(socket.AF_INET6,), daemon=True).start()
    tcp_server(socket.AF_INET)
else:
    host, port = sys.argv[2], int(sys.argv[3])
    selected = sys.argv[4] if len(sys.argv) > 4 else 'both'
    size = int(sys.argv[5]) if len(sys.argv) > 5 else 5
    payload = (b'probe' * ((size+4)//5))[:size]
    for protocol, kind in [('tcp', socket.SOCK_STREAM), ('udp', socket.SOCK_DGRAM)]:
        if selected != 'both' and protocol != selected:
            continue
        with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, kind) as sock:
            sock.settimeout(4)
            if protocol == 'tcp' and os.environ.get('GTM_TEST_TCP_MSS'):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, int(os.environ['GTM_TEST_TCP_MSS']))
            sock.connect((host, port))
            if protocol == 'tcp':
                sock.sendall(len(payload).to_bytes(4, 'big') + payload)
                response = receive_exact(sock, size+4)
            else:
                sock.sendall(payload)
                response = sock.recv(65535)
            assert response == (protocol + ':').encode() + payload
    print(f'PASS: {selected} traffic reached the backend and replies returned.')
