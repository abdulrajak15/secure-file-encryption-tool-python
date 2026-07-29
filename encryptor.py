"""
encryptor.py
=============
Secure File Encryption Tool — Advanced Level Project 2

Implements AES-256-CBC encryption with:
  • PBKDF2-HMAC-SHA256 key derivation  (100,000 iterations)
  • Random 16-byte salt + 16-byte IV per file
  • Salt and IV prepended to encrypted file header
  • No plain-text password stored anywhere
  • Optional logging to encryption.log
  • CLI menu: 1. Encrypt  2. Decrypt  3. Exit

File format (.enc):
  [ 16 bytes SALT ][ 16 bytes IV ][ AES-CBC ciphertext ]

Usage:
  python encryptor.py
"""

import os
import logging
import getpass
from datetime import datetime

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# ─────────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────────
SALT_SIZE       = 16          # bytes
IV_SIZE         = 16          # bytes  (AES block size)
KEY_SIZE        = 32          # bytes  → AES-256
PBKDF2_ITERS    = 100_000
BLOCK_SIZE      = 128         # bits   (AES-CBC padding)
ENC_EXTENSION   = ".enc"

BASE_DIR        = os.path.dirname(os.path.abspath(__file__))
ENCRYPTED_DIR   = os.path.join(BASE_DIR, "encrypted")
DECRYPTED_DIR   = os.path.join(BASE_DIR, "decrypted")
LOG_FILE        = os.path.join(BASE_DIR, "encryption.log")

# ─────────────────────────────────────────────
#  LOGGING SETUP
# ─────────────────────────────────────────────
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)s]  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
#  KEY DERIVATION
# ─────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte AES-256 key from a password using
    PBKDF2-HMAC-SHA256 with the given salt.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# ─────────────────────────────────────────────
#  ENCRYPT
# ─────────────────────────────────────────────
def encrypt_file(input_path: str, password: str) -> str | None:
    """
    Encrypt a file using AES-256-CBC.

    Generates a fresh random salt and IV for every encryption.
    Output format: [16B salt][16B IV][ciphertext]
    Saves to encrypted/<filename>.enc

    Returns the output path on success, None on failure.
    """
    if not os.path.exists(input_path):
        print(f"  [!] File not found: {input_path}")
        logger.error(f"Encrypt failed — file not found: {input_path}")
        return None

    if not os.path.isfile(input_path):
        print(f"  [!] Path is not a file: {input_path}")
        return None

    if not password:
        print("  [!] Password cannot be empty.")
        return None

    try:
        with open(input_path, "rb") as f:
            plaintext = f.read()
    except PermissionError:
        print(f"  [!] Permission denied reading: {input_path}")
        logger.error(f"Permission denied reading: {input_path}")
        return None
    except OSError as e:
        print(f"  [!] Error reading file: {e}")
        logger.error(f"Read error: {e}")
        return None

    # Generate random salt + IV
    salt = os.urandom(SALT_SIZE)
    iv   = os.urandom(IV_SIZE)

    # Derive key
    key = derive_key(password, salt)

    # Pad plaintext to AES block size
    padder = padding.PKCS7(BLOCK_SIZE).padder()
    padded = padder.update(plaintext) + padder.finalize()

    # Encrypt
    cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    # Build output path: encrypted/<original_filename>.enc
    os.makedirs(ENCRYPTED_DIR, exist_ok=True)
    base_name   = os.path.basename(input_path)
    output_name = base_name + ENC_EXTENSION
    output_path = os.path.join(ENCRYPTED_DIR, output_name)

    try:
        with open(output_path, "wb") as f:
            f.write(salt + iv + ciphertext)   # header: salt|IV|ciphertext
    except PermissionError:
        print(f"  [!] Permission denied writing to: {output_path}")
        logger.error(f"Permission denied writing: {output_path}")
        return None
    except OSError as e:
        print(f"  [!] Error writing encrypted file: {e}")
        logger.error(f"Write error: {e}")
        return None

    logger.info(f"Encrypted: {input_path} → {output_path}")
    return output_path


# ─────────────────────────────────────────────
#  DECRYPT
# ─────────────────────────────────────────────
def decrypt_file(enc_path: str, password: str) -> str | None:
    """
    Decrypt a .enc file encrypted by this tool.

    Reads salt + IV from the file header, re-derives the key,
    and decrypts the ciphertext.
    Saves output to decrypted/<original_filename> (strips .enc)

    Returns the output path on success, None on failure.
    """
    if not os.path.exists(enc_path):
        print(f"  [!] File not found: {enc_path}")
        logger.error(f"Decrypt failed — file not found: {enc_path}")
        return None

    if not os.path.isfile(enc_path):
        print(f"  [!] Path is not a file: {enc_path}")
        return None

    if not password:
        print("  [!] Password cannot be empty.")
        return None

    try:
        with open(enc_path, "rb") as f:
            raw = f.read()
    except PermissionError:
        print(f"  [!] Permission denied reading: {enc_path}")
        logger.error(f"Permission denied reading: {enc_path}")
        return None
    except OSError as e:
        print(f"  [!] Error reading file: {e}")
        logger.error(f"Read error: {e}")
        return None

    # Validate minimum file size: at least salt + IV + 1 block
    header_size = SALT_SIZE + IV_SIZE
    if len(raw) < header_size + BLOCK_SIZE // 8:
        print("  [!] File is too small or corrupted.")
        logger.error(f"Decrypt failed — corrupted/invalid file: {enc_path}")
        return None

    # Extract header
    salt       = raw[:SALT_SIZE]
    iv         = raw[SALT_SIZE:SALT_SIZE + IV_SIZE]
    ciphertext = raw[SALT_SIZE + IV_SIZE:]

    # Derive key from provided password + stored salt
    key = derive_key(password, salt)

    # Decrypt
    cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    try:
        padded_plain = decryptor.update(ciphertext) + decryptor.finalize()
    except Exception:
        print("  [!] Decryption failed. The file may be corrupted.")
        logger.error(f"AES decryption error: {enc_path}")
        return None

    # Remove padding
    try:
        unpadder  = padding.PKCS7(BLOCK_SIZE).unpadder()
        plaintext = unpadder.update(padded_plain) + unpadder.finalize()
    except ValueError:
        print("  [!] Wrong password or corrupted file. Decryption aborted.")
        logger.warning(f"Wrong password or corrupted file: {enc_path}")
        return None

    # Build output path: decrypted/<original_filename>  (strip .enc)
    os.makedirs(DECRYPTED_DIR, exist_ok=True)
    base_name   = os.path.basename(enc_path)
    output_name = base_name[:-len(ENC_EXTENSION)] if base_name.endswith(ENC_EXTENSION) else f"decoded_{base_name}"
    output_path = os.path.join(DECRYPTED_DIR, output_name)

    try:
        with open(output_path, "wb") as f:
            f.write(plaintext)
    except PermissionError:
        print(f"  [!] Permission denied writing to: {output_path}")
        logger.error(f"Permission denied writing: {output_path}")
        return None
    except OSError as e:
        print(f"  [!] Error writing decrypted file: {e}")
        logger.error(f"Write error: {e}")
        return None

    logger.info(f"Decrypted: {enc_path} → {output_path}")
    return output_path


# ─────────────────────────────────────────────
#  CLI MENU HANDLERS
# ─────────────────────────────────────────────
def handle_encrypt():
    print("\n  --- ENCRYPT FILE ---")
    file_path = input("  Enter file path to encrypt: ").strip()
    password  = getpass.getpass("  Enter password (hidden): ")

    print("\n  Encrypting...")
    output = encrypt_file(file_path, password)
    if output:
        size_kb = os.path.getsize(output) / 1024
        print(f"  [OK] File encrypted successfully!")
        print(f"  Saved to : {output}")
        print(f"  Size     : {size_kb:.2f} KB")
    else:
        print("  [!] Encryption failed.")


def handle_decrypt():
    print("\n  --- DECRYPT FILE ---")
    file_path = input("  Enter .enc file path to decrypt: ").strip()
    password  = getpass.getpass("  Enter password (hidden): ")

    print("\n  Decrypting...")
    output = decrypt_file(file_path, password)
    if output:
        print(f"  [OK] File decrypted successfully!")
        print(f"  Saved to : {output}")
    else:
        print("  [!] Decryption failed.")


# ─────────────────────────────────────────────
#  MAIN MENU
# ─────────────────────────────────────────────
def display_menu():
    print("\n" + "═" * 44)
    print("    SECURE FILE ENCRYPTION TOOL")
    print("    AES-256 | PBKDF2-SHA256")
    print("═" * 44)
    print("  1. Encrypt a File")
    print("  2. Decrypt a File")
    print("  3. Exit")
    print("═" * 44)


def main():
    print(f"\n  Secure File Encryption Tool — Started {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    logger.info("=== Secure File Encryption Tool started ===")
    os.makedirs(ENCRYPTED_DIR, exist_ok=True)
    os.makedirs(DECRYPTED_DIR, exist_ok=True)

    while True:
        display_menu()
        choice = input("  Enter choice (1-3): ").strip()

        if choice == "1":
            handle_encrypt()
        elif choice == "2":
            handle_decrypt()
        elif choice == "3":
            print("\n  Thank you for using Secure File Encryption Tool. Goodbye!\n")
            logger.info("Tool exited by user.")
            break
        else:
            print("  [!] Invalid choice. Enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
