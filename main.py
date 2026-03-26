from socketserver import ThreadingTCPServer, StreamRequestHandler
import socket
import threading
import os

PROXY_USER = os.environ.get("PROXY_USER", "user")
PROXY_PASS = os.environ.get("PROXY_PASS", "pass")
PORT = int(os.environ.get("PORT", 1080))  # Railway дає свій PORT через env

class Socks5Handler(StreamRequestHandler):
    def handle(self):
        try:
            # handshake
            version = self.rfile.read(1)
            if version != b'\x05':
                return
            nmethods = self.rfile.read(1)
            self.rfile.read(int.from_bytes(nmethods, "big"))
            # send auth required
            self.wfile.write(b"\x05\x02")
            
            # auth
            ver = self.rfile.read(1)
            ulen = self.rfile.read(1)[0]
            username = self.rfile.read(ulen).decode()
            plen = self.rfile.read(1)[0]
            password = self.rfile.read(plen).decode()
            if username != PROXY_USER or password != PROXY_PASS:
                self.wfile.write(b"\x01\x01")
                return
            else:
                self.wfile.write(b"\x01\x00")
            
            # connection request
            ver = self.rfile.read(1)
            cmd = self.rfile.read(1)
            self.rfile.read(1)  # reserved
            atyp = self.rfile.read(1)
            if atyp == b'\x01':  # IPv4
                addr = socket.inet_ntoa(self.rfile.read(4))
            elif atyp == b'\x03':  # domain
                length = self.rfile.read(1)[0]
                addr = self.rfile.read(length).decode()
            port = int.from_bytes(self.rfile.read(2), "big")
            
            # connect
            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote.connect((addr, port))
            self.wfile.write(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
            
            # forward data
            def forward(source, dest):
                while True:
                    data = source.recv(4096)
                    if not data:
                        break
                    dest.sendall(data)
            
            t1 = threading.Thread(target=forward, args=(self.connection, remote))
            t2 = threading.Thread(target=forward, args=(remote, self.connection))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception as e:
            print("Error:", e)

if __name__ == "__main__":
    print(f"Starting SOCKS5 proxy on 0.0.0.0:{PORT}")
    server = ThreadingTCPServer(("0.0.0.0", PORT), Socks5Handler)
    server.serve_forever()
