# client.py
# Entry point — connects to the server and exchanges messages

import socket
from protocol.handshake import client_handshake
from protocol.session import session_send, session_recv

HOST = "localhost"
PORT = 5000

def main():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((HOST, PORT))
            session_key = client_handshake(s, "client/client_cert.pem", "client/client_key.pem", "ca/ca_cert.pem")
            session_send(s, session_key, "Hello from client!")
            msg = session_recv(s, session_key)
            print(f"[*] Received: {msg}")
    except Exception as e:
        print(f"[ERROR] {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()