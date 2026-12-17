import socketserver as ss
import threading


class TCP(ss.BaseRequestHandler):
    def handle(self):
        f = self.request.makefile("rb")
        size = int(f.readline())
        if size > 0:
            self.request.sendall(b"x" * size)
        else:
            assert f.read(-size) == b"x" * (-size)
            self.request.sendall(b"ok")


class UDP(ss.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(self.request[0], self.client_address)


for cls, h in [(ss.ThreadingUDPServer, UDP), (ss.ThreadingTCPServer, TCP)]:
    server = cls(("127.0.0.1", 8000), h)
    threading.Thread(target=server.serve_forever).start()
