import os
import socket
import time

socket.setdefaulttimeout(10)
dst = bytes.fromhex("017f0000011f40")  # 127.0.0.1:8000
count = int(os.environ.get("UDP_COUNT", "200"))
bind = os.environ.get("UDP_BIND", "127.0.0.1")
size = int(os.environ.get("UDP_SIZE", "512"))

# SOCKS5 UDP association with the fake-TCP outbound. Read exactly the reply
# instead of recv(22): a short read would leave bytes that corrupt the next
# request.
def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("socks5 reply truncated")
        buf += part
    return buf


s = socket.create_connection(("127.0.0.1", 1080))
s.sendall(b"\x05\x01\x00")
assert recv_exact(s, 2) == b"\x05\x00"
s.sendall(bytes([5, 3, 0]) + dst)
head = recv_exact(s, 4)
assert head[1] == 0, head
if head[3] == 1:
    r = head + recv_exact(s, 6)
elif head[3] == 4:
    r = head + recv_exact(s, 18)
else:
    raise AssertionError("unexpected address type %d" % head[3])
with s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
    # The association sends to the proxy's own port, so the socket must be
    # bound before the first request; UDP_BIND lets a lab pick the address the
    # return path has to use.
    u.bind((bind, 0))
    u.settimeout(0.5)
    # Partial loss is the point of a weak-network run, so an unanswered
    # datagram is counted, not fatal.
    t = time.monotonic()
    echoed = 0
    for i in range(count):
        pkt = bytes([i & 0xFF]) * size
        # The proxy targets the origin (127.0.0.1:8000) inside the datagram and
        # hands it on over a socket it dialed from the client port; it never
        # reads a datagram addressed to its own port.
        u.sendto(dst + pkt, ("127.0.0.1", int.from_bytes(r[-2:], "big")))
        try:
            got = u.recv(2048)
        except socket.timeout:
            continue
        assert got == dst + pkt, len(got)
        echoed += 1
    print(
        "udp",
        count,
        size,
        round(count * size / 1e6 / (time.monotonic() - t), 2),
        "MB/s echoed %d/%d (%.1f%%)" % (echoed, count, 100.0 * echoed / count),
        flush=True,
    )
