#!/usr/bin/env python3
"""Traffic probes for the end-to-end tests. Each subcommand exits 0 on
success and prints a short reason on failure."""

import argparse
import os
import socket
import struct
import sys
import threading
import time

SO_NO_CHECK = 11
IP_MTU_DISCOVER = 10
IP_PMTUDISC_DO = 2


def pattern(size):
    return bytes((i * 7 + size) & 0xFF for i in range(size))


def fail(reason):
    print(reason)
    sys.exit(1)


def udp_echo_server(args):
    """Echoes datagrams reversed; optionally without UDP checksum."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if args.no_checksum:
        sock.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
    sock.bind((args.bind, args.port))
    while True:
        data, peer = sock.recvfrom(65535)
        sock.sendto(data[::-1], peer)


def family_of(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def udp_echo(args):
    sock = socket.socket(family_of(args.server), socket.SOCK_DGRAM)
    sock.settimeout(3)
    for size in args.sizes:
        payload = pattern(size)
        sock.sendto(payload, (args.server, args.port))
        try:
            reply = sock.recv(65535)
        except socket.timeout:
            fail(f"no reply to {size} bytes")
        if reply != payload[::-1]:
            fail(f"corrupted reply to {size} bytes")


def tcp_server(args):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.bind, args.port))
    listener.listen()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve_tcp, args=(conn,), daemon=True).start()


def serve_tcp(conn):
    """Protocol: 8-byte size request; replies with that many pattern bytes
    after echoing back everything received up to EOF of the upload."""
    with conn:
        size = struct.unpack("!Q", recv_exact(conn, 8))[0]
        upload = recv_exact(conn, size)
        conn.sendall(upload[::-1])


def recv_exact(conn, size):
    chunks, received = [], 0
    while received < size:
        chunk = conn.recv(min(1 << 20, size - received))
        if not chunk:
            raise EOFError
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def tcp_transfer(args):
    payload = os.urandom(args.size)
    with socket.create_connection((args.server, args.port), timeout=10) as conn:
        conn.sendall(struct.pack("!Q", args.size) + payload)
        if recv_exact(conn, args.size) != payload[::-1]:
            fail("corrupted TCP stream")


def port_unreachable(args):
    """The client's ICMPv6 port unreachable must reach the IPv4 server's
    connected socket as ICMP port unreachable."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((args.bind, args.port))
    server.settimeout(5)
    _, peer = server.recvfrom(100)  # sent by the client, which then closes
    time.sleep(0.2)
    server.connect(peer)
    server.send(b"anyone there?")
    try:
        server.recv(100)
    except ConnectionRefusedError:
        return
    except socket.timeout:
        fail("no ICMP error")
    fail("unexpected reply")


def expect_refused(args):
    """A datagram to a closed port must come back as a port unreachable
    error on the connected socket."""
    sock = socket.socket(family_of(args.server), socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.connect((args.server, args.port))
    sock.send(b"anyone there?")
    try:
        sock.recv(100)
    except ConnectionRefusedError:
        return
    except socket.timeout:
        fail("no ICMP error")
    fail("unexpected reply")


def send_and_close(args):
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(("::", args.source_port))
    sock.sendto(b"hello", (args.server, args.port))
    sock.close()


def big_df_reply(args):
    """Server side: answers one datagram with a full-sized, DF datagram,
    then reports the path MTU the kernel learnt towards the client."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    sock.bind((args.bind, args.port))
    sock.settimeout(5)
    _, peer = sock.recvfrom(100)
    sock.connect(peer)
    for _ in range(5):
        try:
            sock.send(bytes(args.size))
        except OSError:
            pass  # EMSGSIZE once the smaller path MTU is known
        time.sleep(0.2)
    mtu = sock.getsockopt(socket.IPPROTO_IP, 14)  # IP_MTU
    if mtu != args.expect_mtu:
        fail(f"path MTU {mtu}, expected {args.expect_mtu}")


# --- raw packets: fragments and ICMP errors with RFC 4884 extensions ---------

ICMP_TIME_EXCEEDED = 11
ICMP_DEST_UNREACHABLE = 3
ICMPV6_DEST_UNREACHABLE = 1
ICMPV6_TIME_EXCEEDED = 3


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_header(src, dst, protocol, payload_len, ident=0, flags_offset=0, ttl=64):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, ident, flags_offset, ttl, protocol, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:]


def ipv6_header(src, dst, next_header, payload_len, hop_limit=64):
    return struct.pack("!IHBB16s16s", 6 << 28, payload_len, next_header, hop_limit,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))


def udp_segment(src_port, dst_port, payload, pseudo):
    segment = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    value = checksum(pseudo + segment) or 0xFFFF
    return segment[:6] + struct.pack("!H", value) + segment[8:]


def pseudo4(src, dst, protocol, length):
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, protocol, length)


def pseudo6(src, dst, next_header, length):
    return (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
            + struct.pack("!IxxxB", length, next_header))


def mpls_extension():
    """RFC 4884 extension structure holding an RFC 4950 MPLS label stack."""
    body = struct.pack("!HBB", 8, 1, 1) + struct.pack("!I", (1234 << 12) | (1 << 8) | 255)
    header = struct.pack("!BBH", 0x20, 0, 0)
    value = checksum(header + body)
    return struct.pack("!BBH", 0x20, 0, value) + body


def original_datagram(quoted):
    """RFC 4884: at least 128 octets, zero-padded."""
    return quoted[:128].ljust(128, b"\0")


def udp_reordered_fragments(args):
    """Sends one UDP datagram as IPv4 fragments, last fragment first."""
    payload = pattern(args.size)
    pseudo = pseudo4(args.bind, args.dst, socket.IPPROTO_UDP, 8 + len(payload))
    segment = udp_segment(args.source_port, args.port, payload, pseudo)
    if not args.checksum:
        segment = segment[:6] + b"\0\0" + segment[8:]
    chunk = 1480
    pieces = [segment[offset:offset + chunk] for offset in range(0, len(segment), chunk)]
    ident = args.ident
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for index in reversed(range(len(pieces))):
        more = 0x2000 if index < len(pieces) - 1 else 0
        flags_offset = more | (index * chunk // 8)
        header = ipv4_header(args.bind, args.dst, socket.IPPROTO_UDP, len(pieces[index]), ident, flags_offset)
        sock.sendto(header + pieces[index], (args.dst, 0))


def udp_receive(args):
    """Receives one datagram and checks it is pattern(size) from `source`."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(("::", args.port))
    sock.settimeout(args.timeout)
    open(args.ready, "w").close()
    try:
        data, peer = sock.recvfrom(65535)
    except socket.timeout:
        fail("no datagram received")
    if peer[0] != args.source:
        fail(f"datagram from {peer[0]}")
    if data != pattern(args.size):
        fail(f"corrupted datagram of {len(data)} bytes")


def icmp_error_with_extension(args):
    """Server: answers the first UDP datagram with an ICMPv4 Time Exceeded
    that quotes it and carries an MPLS extension."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    data, (peer, peer_port) = sock.recvfrom(65535)
    pseudo = pseudo4(peer, args.bind, socket.IPPROTO_UDP, 8 + len(data))
    segment = udp_segment(peer_port, args.port, data, pseudo)
    quoted = ipv4_header(peer, args.bind, socket.IPPROTO_UDP, len(segment), ttl=1) + segment
    body = original_datagram(quoted) + mpls_extension()
    message = struct.pack("!BBHxBxx", ICMP_TIME_EXCEEDED, 0, 0, 128 // 4) + body
    message = message[:2] + struct.pack("!H", checksum(message)) + message[4:]
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    raw.bind((args.bind, 0))
    raw.sendto(message, (peer, 0))


def expect_icmp6_extension(args):
    """Client: sends a UDP datagram and expects an ICMPv6 Time Exceeded with
    the extension moved behind the translated quoted packet."""
    raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    raw.settimeout(args.timeout)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.connect((args.server, args.port))
    local = sock.getsockname()[0]
    sock.send(pattern(64))
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        try:
            message, peer = raw.recvfrom(65535)
        except socket.timeout:
            break
        if message[0] != ICMPV6_TIME_EXCEEDED:
            continue
        if checksum(pseudo6(peer[0], local, socket.IPPROTO_ICMPV6, len(message)) + message):
            fail("bad ICMPv6 checksum")
        original_len = message[4] * 8
        if original_len < 128 or original_len % 8:
            fail(f"original datagram length {original_len}")
        if message[8 + original_len:] != mpls_extension():
            fail("extension missing or altered")
        quoted = message[8:8 + original_len]
        if quoted[8:24] != socket.inet_pton(socket.AF_INET6, local):
            fail("quoted source is not the client")
        if quoted[24:40] != socket.inet_pton(socket.AF_INET6, args.server):
            fail("quoted destination is not the server")
        return
    fail("no ICMPv6 Time Exceeded")


def udp_reply_expect_icmp_extension(args):
    """Server: replies to one UDP datagram, then expects the client's
    Destination Unreachable, translated to ICMPv4 with the extension."""
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    raw.settimeout(args.timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    data, (peer, peer_port) = sock.recvfrom(65535)
    sock.sendto(data, (peer, peer_port))
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        try:
            packet, _ = raw.recvfrom(65535)
        except socket.timeout:
            break
        message = packet[(packet[0] & 0x0F) * 4:]
        if message[0] != ICMP_DEST_UNREACHABLE:
            continue
        if checksum(message):
            fail("bad ICMPv4 checksum")
        original_len = message[5] * 4
        if original_len < 128 or original_len % 4:
            fail(f"original datagram length {original_len}")
        if message[8 + original_len:] != mpls_extension():
            fail("extension missing or altered")
        quoted = message[8:8 + original_len]
        if quoted[12:16] != socket.inet_aton(args.bind) or quoted[16:20] != socket.inet_aton(peer):
            fail("quoted addresses are not the server's reply")
        return
    fail("no ICMPv4 Destination Unreachable")


def icmp6_error_with_extension(args):
    """Client: sends a UDP datagram, and answers the reply with an ICMPv6
    Port Unreachable that quotes it and carries an MPLS extension."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.settimeout(args.timeout)
    sock.connect((args.server, args.port))
    local, local_port = sock.getsockname()[:2]
    sock.send(pattern(64))
    try:
        data = sock.recv(65535)
    except socket.timeout:
        fail("no reply")
    pseudo = pseudo6(args.server, local, socket.IPPROTO_UDP, 8 + len(data))
    segment = udp_segment(args.port, local_port, data, pseudo)
    quoted = ipv6_header(args.server, local, socket.IPPROTO_UDP, len(segment)) + segment
    body = original_datagram(quoted) + mpls_extension()
    # The kernel computes ICMPv6 checksums on raw sockets.
    message = struct.pack("!BBHBxxx", ICMPV6_DEST_UNREACHABLE, 4, 0, 128 // 8) + body
    raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    raw.sendto(message, (args.server, 0))


def fragments_with_destination_options(args):
    """Client: sends a UDP datagram as two fragments whose fragmentable part
    starts with a Destination Options header."""
    probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    probe.connect((args.server, args.port))
    local = probe.getsockname()[0]
    payload = pattern(1200)
    pseudo = pseudo6(local, args.server, socket.IPPROTO_UDP, 8 + len(payload))
    # Next header UDP, length 0 (8 bytes), one PadN option of 4 bytes.
    options = struct.pack("!BBBB4x", socket.IPPROTO_UDP, 0, 1, 4)
    fragmentable = options + udp_segment(args.source_port, args.port, payload, pseudo)
    split = 608
    raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for offset, chunk in ((0, fragmentable[:split]), (split, fragmentable[split:])):
        more = offset == 0
        # The offset field counts 8-byte units in its upper 13 bits.
        fragment = struct.pack("!BBHI", socket.IPPROTO_DSTOPTS, 0, offset | more, args.ident)
        header = ipv6_header(local, args.server, socket.IPPROTO_FRAGMENT, len(fragment) + len(chunk))
        raw.sendto(header + fragment + chunk, (args.server, 0))


def router_advertisement(args):
    """Advertises a NAT64 prefix (PREF64, RFC 8781) to all nodes of a link.
    The router lifetime is zero: nobody takes the sender for a router."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode() + b"\0")
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, args.hop_limit)
    if args.source:
        # Another router: a second link-local address of the interface.
        sock.bind((args.source, 0, 0, socket.if_nametoindex(args.interface)))
    prefix, length = args.pref64.split("/")
    code = [96, 64, 56, 48, 40, 32].index(int(length))
    option = struct.pack("!BBH", 38, 2, (args.lifetime // 8) << 3 | code)
    option += socket.inet_pton(socket.AF_INET6, prefix)[:12]
    # The kernel fills in the checksum.
    packet = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0) + option
    target = ("ff02::1", 0, 0, socket.if_nametoindex(args.interface))
    sent = 0
    while args.count == 0 or sent < args.count:
        try:
            sock.sendto(packet, target)
            sent += 1
        except OSError:
            pass  # no link-local address yet
        time.sleep(args.interval)


def dns64_server(args):
    """A resolver that knows one name: ipv4only.arpa, with its two IPv4
    addresses and their synthesised IPv6 addresses (RFC 7050)."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, 53))
    prefix = socket.inet_pton(socket.AF_INET6, args.prefix)[:12]
    well_known = [bytes([192, 0, 0, 170]), bytes([192, 0, 0, 171])]
    while True:
        query, peer = sock.recvfrom(512)
        end = query.index(b"\0", 12) + 5
        name, (qtype, _) = query[12:end - 4], struct.unpack("!HH", query[end - 4:end])
        answers = []
        if name.lower() == b"\x08ipv4only\x04arpa\0":
            if qtype == 28:
                answers = [prefix + address for address in well_known]
            elif qtype == 1:
                answers = well_known
        known = name.lower() == b"\x08ipv4only\x04arpa\0"
        reply = query[:2] + struct.pack("!HHHHH", 0x8180 if known else 0x8183, 1, len(answers), 0, 0) + query[12:end]
        for answer in answers:
            reply += struct.pack("!HHHIH", 0xC00C, qtype, 1, 60, len(answer)) + answer
        sock.sendto(reply, peer)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("udp-echo-server")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=7)
    p.add_argument("--no-checksum", action="store_true")
    p.set_defaults(run=udp_echo_server)

    p = sub.add_parser("udp-echo")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=7)
    p.add_argument("--sizes", type=int, nargs="+", default=[100])
    p.set_defaults(run=udp_echo)

    p = sub.add_parser("tcp-server")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=9)
    p.set_defaults(run=tcp_server)

    p = sub.add_parser("tcp-transfer")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=9)
    p.add_argument("--size", type=int, default=4 << 20)
    p.set_defaults(run=tcp_transfer)

    p = sub.add_parser("port-unreachable")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=5000)
    p.set_defaults(run=port_unreachable)

    p = sub.add_parser("router-advertisement")
    p.add_argument("--interface", required=True)
    p.add_argument("--pref64", required=True)
    p.add_argument("--lifetime", type=int, default=600)
    p.add_argument("--interval", type=float, default=0.3)
    p.add_argument("--count", type=int, default=0)
    p.add_argument("--hop-limit", type=int, default=255)
    p.add_argument("--source")
    p.set_defaults(run=router_advertisement)

    p = sub.add_parser("dns64-server")
    p.add_argument("--bind", required=True)
    p.add_argument("--prefix", required=True)
    p.set_defaults(run=dns64_server)

    p = sub.add_parser("expect-refused")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=5000)
    p.set_defaults(run=expect_refused)

    p = sub.add_parser("send-and-close")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--source-port", type=int, default=5001)
    p.set_defaults(run=send_and_close)

    p = sub.add_parser("big-df-reply")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=6000)
    p.add_argument("--size", type=int, default=1472)
    p.add_argument("--expect-mtu", type=int, required=True)
    p.set_defaults(run=big_df_reply)

    p = sub.add_parser("udp-reordered-fragments")
    p.add_argument("--bind", required=True)
    p.add_argument("--dst", required=True)
    p.add_argument("--port", type=int, default=7100)
    p.add_argument("--source-port", type=int, default=7101)
    p.add_argument("--size", type=int, default=4000)
    p.add_argument("--checksum", action="store_true")
    p.add_argument("--ident", type=lambda value: int(value, 0), default=0x4242)
    p.set_defaults(run=udp_reordered_fragments)

    p = sub.add_parser("udp-receive")
    p.add_argument("--source", required=True)
    p.add_argument("--port", type=int, default=7100)
    p.add_argument("--size", type=int, default=4000)
    p.add_argument("--timeout", type=float, default=3)
    p.add_argument("--ready", required=True)
    p.set_defaults(run=udp_receive)

    p = sub.add_parser("icmp-error-with-extension")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=7200)
    p.set_defaults(run=icmp_error_with_extension)

    p = sub.add_parser("expect-icmp6-extension")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=7200)
    p.add_argument("--timeout", type=float, default=3)
    p.set_defaults(run=expect_icmp6_extension)

    p = sub.add_parser("udp-reply-expect-icmp-extension")
    p.add_argument("--bind", required=True)
    p.add_argument("--port", type=int, default=7300)
    p.add_argument("--timeout", type=float, default=5)
    p.set_defaults(run=udp_reply_expect_icmp_extension)

    p = sub.add_parser("icmp6-error-with-extension")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=7300)
    p.add_argument("--timeout", type=float, default=3)
    p.set_defaults(run=icmp6_error_with_extension)

    p = sub.add_parser("fragments-with-destination-options")
    p.add_argument("server")
    p.add_argument("--port", type=int, default=7400)
    p.add_argument("--source-port", type=int, default=7401)
    p.add_argument("--ident", type=lambda value: int(value, 0), default=0x4343)
    p.set_defaults(run=fragments_with_destination_options)

    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
