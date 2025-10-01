import os
import sys
import base64
import struct
import time
from getpass import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend

SALT_SIZE = 16
ITERATIONS = 100_000

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    return base64.urlsafe_b64encode(key)

def encrypt_file(input_file: str, output_file: str, password: str):
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    with open(input_file, 'rb') as f:
        data = f.read()

    filename_bytes = os.path.basename(input_file).encode()
    filename_len = len(filename_bytes)
    timestamp = int(time.time())
    metadata = struct.pack(f"!H{filename_len}sQI", filename_len, filename_bytes, len(data), timestamp)

    encrypted_data = fernet.encrypt(metadata + data)

    with open(output_file, 'wb') as f:
        f.write(salt + encrypted_data)

    print(f"[+] File encrypted successfully -> {output_file}")
    print(f"    Original filename: {input_file}")
    print(f"    Size: {len(data)} bytes")
    print(f"    Timestamp: {time.ctime(timestamp)}")

def decrypt_file(input_file: str, output_file: str, password: str):
    with open(input_file, 'rb') as f:
        content = f.read()
    salt = content[:SALT_SIZE]
    encrypted_data = content[SALT_SIZE:]
    key = derive_key(password, salt)
    fernet = Fernet(key)
    try:
        decrypted_data = fernet.decrypt(encrypted_data)
    except Exception:
        print("[-] Decryption failed: incorrect password or corrupted file")
        return

    filename_len = struct.unpack("!H", decrypted_data[:2])[0]
    filename = decrypted_data[2:2+filename_len].decode()
    file_size, timestamp = struct.unpack("!QI", decrypted_data[2+filename_len:2+filename_len+12])
    file_content = decrypted_data[2+filename_len+12:]

    if len(file_content) != file_size:
        print("[-] Warning: file size mismatch! Possible tampering.")
    
    with open(output_file, 'wb') as f:
        f.write(file_content)

    print(f"[+] File decrypted successfully -> {output_file}")
    print(f"    Original filename: {filename}")
    print(f"    Size: {file_size} bytes")
    print(f"    Timestamp: {time.ctime(timestamp)}")

def print_usage():
    print("Usage:")
    print("  python secure_transfer.py encrypt <input_file> <output_file>")
    print("  python secure_transfer.py decrypt <input_file> <output_file>")

if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ('encrypt', 'decrypt'):
        print_usage()
        sys.exit(1)

    mode = sys.argv[1]
    infile = sys.argv[2]
    outfile = sys.argv[3]

    password = getpass("Enter password: ")
    if not password:
        print("[-] Password cannot be empty")
        sys.exit(1)

    if mode == 'encrypt':
        encrypt_file(infile, outfile, password)
    elif mode == 'decrypt':
        decrypt_file(infile, outfile, password)
