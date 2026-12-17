"""Writes client.json/server.json for xhttp-box and the matching YAML for the
upstream reference binary.

    gen.py              client dials the server over the veth
    gen.py -o impaired  client dials the impairer in its own namespace

The server needs a direct outbound: without one it never routes the streams
that arrive over the tunnel.
"""

import json
import sys

SERVER = "192.0.2.2"
PORT = 40443
PSK = "lab-only-12345678901234567890"

shared = dict(
    type="kcp-over-tcp",
    tag="kcp",
    interface="eth0",
    server_name="lab.example",
    psk=PSK,
    window=2048,
    data_shards=10,
    parity_shards=3,
)
client_out = dict(shared, server=SERVER, server_port=PORT, conn_num=3)
server_in = dict(shared, listen=SERVER, listen_port=PORT)

impaired = len(sys.argv) > 2 and sys.argv[1] == "-o" and sys.argv[2] == "impaired"
if impaired:
    # The impairer listens on the namespace's own eth0, so the client's ARP
    # neighbour and therefore its L2 destination is that end of the veth.
    client_out.update(server="192.0.2.1", server_port=11000)

# The reference build prints nothing to stdout, so the adapted pair logs at
# warn level too: the lab compares them on one log stream.
json.dump(
    dict(
        log=dict(level="warn"),
        inbounds=[dict(type="socks", listen="127.0.0.1", listen_port=1080)],
        outbounds=[client_out],
    ),
    open("client.json", "w"),
)
json.dump(
    dict(log=dict(level="warn"), inbounds=[server_in], outbounds=[dict(type="direct")]),
    open("server.json", "w"),
)

# Upstream reference configs never go through the impairer.
kcp = dict(sndwnd=2048, rcvwnd=2048, data_shards=10, parity_shards=3)
json.dump(
    dict(
        mode="client",
        psk=PSK,
        interface="eth0",
        tls=dict(enabled=True, sni="lab.example", server_names=["lab.example"]),
        kcp=kcp,
        server_addr=SERVER + ":" + str(PORT),
        conn_num=3,
        socks5=dict(listen="127.0.0.1:1080"),
    ),
    open("client.yaml", "w"),
)
json.dump(
    dict(
        mode="server",
        psk=PSK,
        interface="eth0",
        tls=dict(enabled=True, sni="lab.example", server_names=["lab.example"]),
        kcp=kcp,
        listen_addr=SERVER + ":" + str(PORT),
    ),
    open("server.yaml", "w"),
)
