
import socket

ports = [5055, 8081, 8765, 9000, 49152]

for port in ports:
    try:
        server = socket.socket()
        server.bind(("127.0.0.1", port))
        print(f"Port {port}: AVAILABLE")
        server.close()
    except OSError:
        print(f"Port {port}: BLOCKED")

