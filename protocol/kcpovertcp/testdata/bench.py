import socket
import time
import concurrent.futures as f

socket.setdefaulttimeout(10)
dst = bytes.fromhex("017f0000011f40")


def start(cmd):
    s = socket.create_connection(("127.0.0.1", 1080))
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(bytes([5, cmd, 0]) + dst)
    r = s.recv(22)
    assert r[1] == 0, r
    return s, int.from_bytes(r[-2:], "big")


def check(size):
    s, _ = start(1)
    with s:
        s.sendall(str(size).encode() + b"\n")
        if size < 0:
            s.sendall(b"x" * (-size))
        assert s.makefile("rb").read(max(size, 2)) == (
            b"x" * size if size > 0 else b"ok"
        )


check(1024)
s, port = start(3)
with s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
    for i in range(3):
        pkt = b"\0\0\0" + dst + bytes([i]) * 128
        u.sendto(pkt, ("127.0.0.1", port))
        assert u.recv(2048) == pkt
print("TCP+UDP ok", flush=True)
for n, size in [(1, 24000000), (1, -24000000), (3, 8000000)]:
    with f.ThreadPoolExecutor(n) as pool:
        t = time.monotonic()
        list(pool.map(check, [size] * n))
        print(
            n, size, round(n * abs(size) / 1e6 / (time.monotonic() - t), 2), flush=True
        )
