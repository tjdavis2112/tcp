"""
Annotated TCP sniffer for the client.py / server.py lab.
Prints every packet between ports 4444 (server) and 4446 (client),
what each header field is, and which phase of the connection it belongs to.

Run:  python sniff.py      (start BEFORE server.py / client.py)
"""
from scapy.all import sniff, IP, TCP, conf

SERVER_PORT = 4444
CLIENT_PORT = 4446

LEGEND = """
=========================== FIELD LEGEND ===========================
IP layer (gets the packet to the right machine)
  src/dst     IP addresses of each end
  ttl         Time To Live: hops left before a router drops it.
              Windows starts at 128, Linux at 64 (an OS fingerprint).
  id          IP identification number, used to reassemble fragments
  len         Total packet size in bytes (IP header + TCP header + data)

TCP layer (gets the bytes to the right app, reliably and in order)
  ports       Which app on each machine. Server = fixed well-known port,
              client = normally a random ephemeral port (we pinned 4446).
  flags       Control bits: SYN = open, ACK = acknowledgment number is valid,
              PSH = deliver to the app now, FIN = done sending,
              RST = abort, URG/ECE/CWR = rarely seen.
  seq         Position of this packet's first byte in the sender's stream.
              Shown relative to the random starting number (ISN), plus raw.
  ack         "I've received everything up to here; send byte N next."
  win         Receive window: how many more bytes the sender can accept
              right now (flow control). Multiplied by 2^WScale if scaling
              was agreed during the handshake.
  hdr         TCP header length (20 bytes + options)
  options     Only negotiated in the SYN / SYN-ACK:
                MSS      biggest data chunk per packet this side will accept
                WScale   window multiplier (shift count) for large windows
                SAckOK   selective ACK: can ACK non-contiguous blocks
                Timestamp  helps RTT measurement and wraparound protection
  data        Application payload. TCP doesn't care what it is.
===================================================================
"""

FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
              "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}

# per-connection state, reset on every new SYN
isn = {}        # role -> initial sequence number
wscale = {}     # role -> window scale shift from its SYN
fins = set()    # roles that have sent FIN
handshake_step = 0
count = 0


def role(port):
    return "server" if port == SERVER_PORT else "client"


def other(r):
    return "client" if r == "server" else "server"


def explain(src, flags, payload_len):
    global handshake_step
    if "R" in flags:
        return ("RST: abort. The connection is killed immediately with no graceful close "
                "(nothing listening, app force-closed, or unread data left at close).")
    if flags == "S":
        handshake_step = 1
        return ("HANDSHAKE 1/3, SYN: the client asks to open a connection. It picks a random "
                "Initial Sequence Number (ISN) and advertises its capabilities in options.")
    if flags == "SA":
        handshake_step = 2
        return ("HANDSHAKE 2/3, SYN-ACK: the server agrees. ack = client ISN + 1 (the SYN uses "
                "one sequence number). It sends its own random ISN and options.")
    if "F" in flags:
        fins.add(src)
        return (f"TEARDOWN, FIN from {src}: '{src} has no more data to send.' This is a half-close: "
                f"{other(src)} can still send until it sends its own FIN. A FIN uses one sequence number.")
    if payload_len:
        return (f"DATA: {payload_len} bytes of application data from {src}. PSH tells the "
                "receiver to hand it to the app now instead of waiting for more.")
    if flags == "A":
        if handshake_step == 2 and src == "client":
            handshake_step = 3
            return ("HANDSHAKE 3/3, ACK: the client acknowledges the server's ISN (ack = server ISN + 1). "
                    "The connection is ESTABLISHED. connect() and accept() return now.")
        if other(src) in fins:
            if src in fins:
                return (f"TEARDOWN, final ACK of {other(src)}'s FIN. The connection is closed. The side "
                        "that sent the first FIN waits in TIME_WAIT for a while so that stray "
                        "late packets don't get confused with a new connection.")
            return f"TEARDOWN, ACK of {other(src)}'s FIN."
        return ("ACK: confirms bytes received up to ack-1. No data, just bookkeeping. "
                "Data that is never ACKed gets retransmitted.")
    return "Other / unusual flag combination."


def fmt_options(opts):
    out = []
    for name, val in opts:
        if name in ("NOP", "EOL"):
            continue  # padding only
        if name == "SAckOK":
            out.append("SAckOK")
        elif name == "Timestamp":
            out.append(f"Timestamp(val={val[0]}, echo={val[1]})")
        else:
            out.append(f"{name}={val}")
    return ", ".join(out)


def describe(pkt):
    global count, fins, handshake_step
    if IP not in pkt or TCP not in pkt:
        return
    ip, t = pkt[IP], pkt[TCP]
    src, dst = role(t.sport), role(t.dport)
    flags = str(t.flags)

    # new connection: reset state
    if flags == "S":
        isn.clear(); wscale.clear(); fins = set(); handshake_step = 0

    # remember ISNs and window scale from the SYN / SYN-ACK
    if "S" in flags:
        isn[src] = t.seq
        for name, val in t.options:
            if name == "WScale":
                wscale[src] = val

    payload_len = ip.len - ip.ihl * 4 - t.dataofs * 4
    data = bytes(t.payload)[:payload_len]

    count += 1
    label = ", ".join(FLAG_NAMES[f] for f in flags if f in FLAG_NAMES)
    print(f"\n[{count}] {src} {ip.src}:{t.sport} -> {dst} {ip.dst}:{t.dport}   flags=[{label}]")
    print(f"    {explain(src, flags, payload_len)}")
    print(f"    IP : ttl={ip.ttl}  id={ip.id}  len={ip.len}")

    rel_seq = (t.seq - isn[src]) % 2**32 if src in isn else "?"
    seq_s = f"seq={rel_seq} (raw {t.seq})"
    if "A" in flags:
        rel_ack = (t.ack - isn[dst]) % 2**32 if dst in isn else "?"
        ack_s = f"ack={rel_ack} (raw {t.ack})"
    else:
        ack_s = "ack=- (ACK flag not set)"

    # window scaling applies only after the handshake, and only if both sides offered it
    if "S" not in flags and src in wscale and dst in wscale:
        win_s = f"win={t.window} (x{2**wscale[src]} = {t.window << wscale[src]} bytes)"
    else:
        win_s = f"win={t.window}"

    print(f"    TCP: {seq_s}  {ack_s}")
    print(f"         {win_s}  hdr={t.dataofs * 4}B")
    if t.options:
        print(f"         options: {fmt_options(t.options)}")
    if data:
        print(f"         data: {data!r}")


print(LEGEND)
print(f"sniffing on {conf.loopback_name} ... (Ctrl+C to stop)")
sniff(
    iface=conf.loopback_name,                                     # Npcap loopback adapter
    filter=f"tcp port {SERVER_PORT} and tcp port {CLIENT_PORT}",  # BPF capture filter
    prn=describe,
    store=False,
)