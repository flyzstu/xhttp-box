# Prints each step of the UDP association so a failing step is named.
import socket
s = socket.create_connection(("127.0.0.1", 1080), timeout=5)
s.sendall(b"\5\1\0")
print("greet", s.recv(2).hex(), flush=True)
s.sendall(b"\5\3\0\1\0\0\0\0\0\0")
r = s.recv(10)
print("reply", r.hex(), flush=True)
port = int.from_bytes(r[8:10], "big")
print("relay port", port, flush=True)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(5)
pkt = b"\0\0\0\1\x7f\0\0\1\x1f\100" + bytes([1]) * 128
u.sendto(pkt, ("127.0.0.1", port))
print("sent", len(pkt), flush=True)
d, addr = u.recvfrom(2048)
print("recv", len(d), "from", addr, "match", d == pkt, flush=True)
# second datagram on the same association
pkt2 = b"\0\0\0\1\x7f\0\0\1\x1f\100" + bytes([2]) * 128
u.sendto(pkt2, ("127.0.0.1", port))
d2, _ = u.recvfrom(2048)
print("recv2", len(d2), "match", d2 == pkt2, flush=True)
