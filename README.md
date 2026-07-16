# Secure Chunked File Transfer System

A lightweight, cryptographically secure file transfer application built in Python. This project implements a secure client-server model capable of uploading and downloading files of any size safely using custom binary streaming, chunk-by-chunk encryption, and integrity verification.

---

## 🔒 Cryptographic Design & Architecture

To achieve absolute confidentiality and integrity, this system uses an **Encrypt-then-MAC (EtM)** pipeline:

*   **Key Derivation:** A 256-bit Master Key is put through **HKDF-SHA256** to derive two separate, cryptographically strong keys:
    *   `K_E` (Encryption Key)
    *   `K_M` (Integrity/MAC Key)
*   **Confidentiality:** Chunks of 64KB are encrypted using **AES-256-CBC** with a unique Initialization Vector (IV) generated via `os.urandom()` for each chunk.
*   **Integrity (Anti-Tampering):** Each encrypted chunk is paired with an **HMAC-SHA256** signature computed over the `IV + Ciphertext` block.
*   **Zero-Trust Storage:** Files are stored on the server disk in their raw, encrypted state. During retrieval, the server verifies the HMAC signature *before* decrypting or streaming any bytes back, completely mitigating **Padding Oracle Attacks**.
*   **Custom Framing Protocol:** Includes a binary length-prefixed protocol (`struct`) over raw TCP sockets to prevent **TCP Packet Coalescing** (chunk merging/fragmentation errors).

---

## 🛠️ Installation & Setup

### 1. Prerequisites
Ensure you have Python 3.x installed along with the `cryptography` library.

```bash
pip install cryptography
