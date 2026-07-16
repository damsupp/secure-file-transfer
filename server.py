import os
import socket
import struct
from crypto_core import CHUNK_SIZE, HMAC_SIZE, IV_SIZE, derive_keys, decrypt_and_verify_chunk

MASTER_SHARED_KEY = b"ThisIsASuperSecretSharedMasterKey!"
PORT = 8080
STORAGE_DIR = "./server_storage"

os.makedirs(STORAGE_DIR, exist_ok=True)
enc_key, mac_key = derive_keys(MASTER_SHARED_KEY)

def recv_all(conn: socket.socket, num_bytes: int) -> bytes:
    """Helper to reliably read exactly num_bytes from a TCP socket."""
    buffer = b""
    while len(buffer) < num_bytes:
        chunk = conn.recv(num_bytes - len(buffer))
        if not chunk:
            raise ConnectionError("Socket connection closed prematurely.")
        buffer += chunk
    return buffer

def handle_upload(conn: socket.socket):
    filename = conn.recv(1024).decode().strip()
    conn.sendall(b"READY_TO_RECEIVE")
    
    filepath = os.path.join(STORAGE_DIR, filename + ".enc")
    print(f"[*] Storing encrypted file at: {filepath}")
    
    with open(filepath, "wb") as f:
        while True:
            # 1. Read the 5-byte network header
            # (1 byte for EOF/CONTINUE flag, 4 bytes for payload size)
            header = recv_all(conn, 5)
            is_last_byte, payload_len = struct.unpack("!?I", header)
            
            # 2. Read the EXACT payload size specified
            payload = recv_all(conn, payload_len)
            
            # 3. Write metadata and payload cleanly to disk
            disk_metadata = b"EOF     " if is_last_byte else b"CONTINUE"
            disk_header = struct.pack("!I8s", payload_len, disk_metadata)
            f.write(disk_header + payload)
            
            if is_last_byte:
                break
            
    print(f"[+] Securely stored encrypted file: {filename}")

def handle_download(conn: socket.socket):
    filename = conn.recv(1024).decode().strip()
    filepath = os.path.join(STORAGE_DIR, filename + ".enc")
    
    if not os.path.exists(filepath):
        conn.sendall(b"FILE_NOT_FOUND")
        return
        
    conn.sendall(b"OK")
    print(f"[*] Safe Retrieval: Decrypting and verifying {filename} chunks...")
    
    with open(filepath, "rb") as f:
        while True:
            header_data = f.read(12)
            if not header_data or len(header_data) < 12:
                break
                
            payload_len, metadata = struct.unpack("!I8s", header_data)
            payload = f.read(payload_len)
            
            is_last = metadata.startswith(b"EOF")
            
            try:
                decrypted = decrypt_and_verify_chunk(payload, enc_key, mac_key, is_last)
                
                # Send back to client using the same robust framing:
                # 1 byte (is_last flag) + 4 bytes (decrypted payload size)
                network_header = struct.pack("!?I", is_last, len(decrypted))
                conn.sendall(network_header + decrypted)
            except Exception as e:
                print(f"[-] Integrity breach detected on file {filename}: {e}")
                conn.close()
                return
            
            if is_last:
                break
            
    print(f"[+] Safely retrieved and sent file: {filename}")

def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen(5)
    print(f"[*] Cryptographic File Server listening on port {PORT}...")

    try:
        while True:
            conn, addr = server.accept()
            action_data = conn.recv(10)
            if not action_data:
                conn.close()
                continue
                
            action = action_data.decode().strip()
            if action == "UPLOAD":
                handle_upload(conn)
            elif action == "DOWNLOAD":
                handle_download(conn)
            conn.close()
    except KeyboardInterrupt:
        print("\n[*] Shutting down cryptographic server safely.")
    finally:
        server.close()

if __name__ == "__main__":
    main()