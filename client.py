import socket

SERVER = ("127.0.0.1", 4444)
CLIENT_PORT = 4446  # fixed source port so it's easy to filter

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", CLIENT_PORT))

    print("[client] connecting...")
    s.connect(SERVER)  # blocks until the 3-way handshake completes
    print("[client] connected")

    s.sendall(b"hello")
    print(f"[client] got {s.recv(1024)!r}")

print("[client] closed")