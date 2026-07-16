import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK_SIZE = 64 * 1024  # 64KB chunks
HMAC_SIZE = 32          # SHA-256 produces 32 bytes
IV_SIZE = 16            # AES block size

def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derives independent 256-bit Encryption and MAC keys from a master key."""
    hkdf_enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"file-encryption")
    hkdf_mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"file-integrity")
    return hkdf_enc.derive(master_key), hkdf_mac.derive(master_key)

def encrypt_chunk(plaintext: bytes, enc_key: bytes, mac_key: bytes, is_last: bool) -> bytes:
    """Encrypts a single chunk of data and appends an HMAC to create an EtM packet."""
    iv = os.urandom(IV_SIZE)
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    
    # We must pad the data because CBC requires block-aligned inputs
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext)
    if is_last:
        padded_data += padder.finalize()
    
    ciphertext = encryptor.update(padded_data)
    if is_last:
        ciphertext += encryptor.finalize()
        
    # Construct the payload
    payload_to_mac = iv + ciphertext
    
    # Compute HMAC over IV + Ciphertext
    h = HMAC(mac_key, hashes.SHA256())
    h.update(payload_to_mac)
    mac = h.finalize()
    
    return payload_to_mac + mac

def decrypt_and_verify_chunk(chunk_payload: bytes, enc_key: bytes, mac_key: bytes, is_last: bool) -> bytes:
    """Verifies HMAC first, then decrypts and unpads the payload."""
    if len(chunk_payload) < IV_SIZE + HMAC_SIZE:
        raise ValueError("Malformed packet: Payload too small.")
        
    # Split payload components
    mac = chunk_payload[-HMAC_SIZE:]
    payload_to_mac = chunk_payload[:-HMAC_SIZE]
    iv = payload_to_mac[:IV_SIZE]
    ciphertext = payload_to_mac[IV_SIZE:]
    
    # 1. VERIFY INTEGRITY (Critical: Verify before decrypting!)
    h = HMAC(mac_key, hashes.SHA256())
    h.update(payload_to_mac)
    h.verify(mac)  # Raises InvalidSignature if tampered
    
    # 2. DECRYPT
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    
    padded_plaintext = decryptor.update(ciphertext)
    if is_last:
        padded_plaintext += decryptor.finalize()
        
    # Unpad
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext)
    if is_last:
        plaintext += unpadder.finalize()
        
    return plaintext