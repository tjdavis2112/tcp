import socket

HOST, PORT = "127.0.0.1", 4444

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen()
    print(f"[server] listening on {HOST}:{PORT}")

    # accept() returns only AFTER the OS has completed SYN / SYN-ACK / ACK
    conn, addr = s.accept()
    with conn:
        print(f"[server] accepted {addr} (handshake already done by the OS)")
        data = conn.recv(1024)
        print(f"[server] got {data!r}")
        conn.sendall(b"hello back")

print("[server] closed")