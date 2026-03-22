# server.py
# Entry point — starts the server and handles one client connection

import socket
from protocol.handshake import server_handshake
from protocol.session import session_send, session_recv

HOST = "localhost"
PORT = 5000

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST,PORT))
        s.listen(1)
        print(f"[*] Listening on {HOST}:{PORT}")
        conn, addr = s.accept()
    
        session_key =server_handshake(conn,"server/server_cert.pem", "server/server_key.pem", "ca/ca_cert.pem")
        
        msg = session_recv(conn, session_key)
        print(f"[*] Received: {msg}")
        session_send(conn, session_key, "Hello from server!")

if __name__ == "__main__":
    main()