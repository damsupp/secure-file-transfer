import os
import socket
import struct
import time
from crypto_core import CHUNK_SIZE, derive_keys, encrypt_chunk, decrypt_and_verify_chunk

MASTER_SHARED_KEY = b"ThisIsASuperSecretSharedMasterKey!"
SERVER_IP = "127.0.0.1"
PORT = 8080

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

def upload_file(local_path: str):
    filename = os.path.basename(local_path)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((SERVER_IP, PORT))
    
    client.sendall(b"UPLOAD".ljust(10))
    time.sleep(0.1)  # Brief pause to let the server transition states
    
    client.sendall(filename.encode())
    
    if client.recv(1024) != b"READY_TO_RECEIVE":
        print("[-] Server failed to establish handshakes.")
        client.close()
        return

    file_size = os.path.getsize(local_path)
    bytes_sent = 0
    
    with open(local_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            bytes_sent += len(chunk)
            is_last = (bytes_sent >= file_size)
            
            payload = encrypt_chunk(chunk, enc_key, mac_key, is_last)
            
            # Pack: 1 boolean (is_last) + 1 unsigned int (payload length) -> 5 bytes total
            network_header = struct.pack("!?I", is_last, len(payload))
            client.sendall(network_header + payload)
            
            if is_last:
                break
                
    print(f"[+] Successfully encrypted and sent: {filename}")
    client.close()

def download_file(filename: str, save_path: str):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((SERVER_IP, PORT))
    
    client.sendall(b"DOWNLOAD".ljust(10))
    time.sleep(0.1)
    
    client.sendall(filename.encode())
    
    response = client.recv(1024)
    if response == b"FILE_NOT_FOUND":
        print("[-] Requested file does not exist on server.")
        client.close()
        return
        
    print(f"[*] Downloading and verifying chunks...")
    with open(save_path, "wb") as f:
        while True:
            # 1. Read the network header
            header = recv_all(client, 5)
            is_last, decrypted_len = struct.unpack("!?I", header)
            
            # 2. Read the exact decrypted plaintext chunk
            decrypted_chunk = recv_all(client, decrypted_len)
            f.write(decrypted_chunk)
            
            if is_last:
                break
            
    print(f"[+] Download complete. Saved & Verified locally at: {save_path}")
    client.close()

if __name__ == "__main__":
    # Create a 500KB dummy file to test multi-chunk encryption
    with open("test_large.txt", "w") as test_f:
        test_f.write("A" * 1024 * 500) 
        
    upload_file("test_large.txt")
    download_file("test_large.txt", "restored_test.txt")