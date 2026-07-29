# Secure File Encryption Tool
**Advanced Level — Project 2**

A Python CLI tool that securely encrypts and decrypts any file type using
**AES-256-CBC** encryption with **PBKDF2-HMAC-SHA256** key derivation.

---

## Project Structure

```
secure_encryption_tool/
├── encryptor.py        # Main tool — encryption engine + CLI menu
├── sample.txt          # Sample file for testing
├── README.md
├── encryption.log      # Auto-created: logs all events
├── encrypted/          # Auto-created: stores .enc output files
└── decrypted/          # Auto-created: stores decrypted output files
```

---

## Installation

```bash
pip install cryptography
```

No other external packages needed.

---

## How to Run

```bash
cd secure_encryption_tool
python encryptor.py
```

Menu:

```
════════════════════════════════════════════
    SECURE FILE ENCRYPTION TOOL
    AES-256 | PBKDF2-SHA256
════════════════════════════════════════════
  1. Encrypt a File
  2. Decrypt a File
  3. Exit
════════════════════════════════════════════
```

---

## How Encryption Works

```
Password ──┐
           ▼
  PBKDF2-HMAC-SHA256         (100,000 iterations)
  + Random 16-byte SALT  ──► 32-byte AES-256 KEY
           │
           ▼
  Random 16-byte IV
           │
           ▼
  AES-256-CBC Encrypt(plaintext)
           │
           ▼
  Output File:
  [ 16B SALT ][ 16B IV ][ Ciphertext ]
  → saved to  encrypted/<filename>.enc
```

**Decryption reverses this:**
1. Read salt + IV from the first 32 bytes of the `.enc` file.
2. Re-derive the AES key from your password + stored salt.
3. Decrypt ciphertext → remove PKCS7 padding → original bytes.
4. Save to `decrypted/<filename>`.

**No password is ever stored.** Wrong password = padding error = safe rejection.

---

## Features

| Feature                     | Detail                                |
|-----------------------------|---------------------------------------|
| Cipher                      | AES-256-CBC                           |
| Key derivation              | PBKDF2-HMAC-SHA256, 100,000 iterations|
| Salt                        | 16 bytes random per file              |
| IV                          | 16 bytes random per file              |
| Password input              | Hidden via `getpass` (not echoed)     |
| Works with                  | Text, images, PDFs, binaries          |
| Logging                     | `encryption.log` — events + errors    |
| Wrong password detection    | PKCS7 unpadding error → clear message |

---

## Sample Output

**Encrypt:**
```
  Enter file path to encrypt: sample.txt
  Enter password (hidden):

  Encrypting...
  [OK] File encrypted successfully!
  Saved to : encrypted/sample.txt.enc
  Size     : 0.73 KB
```

**Decrypt (correct password):**
```
  Enter .enc file path to decrypt: encrypted/sample.txt.enc
  Enter password (hidden):

  Decrypting...
  [OK] File decrypted successfully!
  Saved to : decrypted/sample.txt
```

**Decrypt (wrong password):**
```
  [!] Wrong password or corrupted file. Decryption aborted.
```

---

## Error Handling

| Scenario              | Behavior                                    |
|-----------------------|---------------------------------------------|
| File not found        | Clear error message, no crash               |
| Wrong password        | PKCS7 padding error caught, safe rejection  |
| Corrupted .enc file   | Gracefully detected and rejected            |
| Empty password        | Rejected before any operation               |
| Permission error      | Caught and reported                         |

---

## Logging

All events are written to `encryption.log`:

```
2026-07-29 01:47:29  [INFO]     Encrypted: sample.txt → encrypted/sample.txt.enc
2026-07-29 01:47:30  [INFO]     Decrypted: encrypted/sample.txt.enc → decrypted/sample.txt
2026-07-29 01:47:30  [WARNING]  Wrong password or corrupted file: encrypted/sample.txt.enc
2026-07-29 01:47:30  [ERROR]    Decrypt failed — file not found: nonexistent.enc
```

---

## Test Results

| Test                          | Input                        | Result                      |
|-------------------------------|------------------------------|-----------------------------|
| Encrypt text file             | sample.txt + valid password  | ✅ .enc file created        |
| Decrypt with correct password | .enc + same password         | ✅ Original restored        |
| Decrypt with wrong password   | .enc + wrong password        | ✅ Safely rejected          |
| File not found                | nonexistent.enc              | ✅ Error shown              |
| Corrupted .enc file           | Garbage bytes                | ✅ Safely rejected          |
| Empty password                | ""                           | ✅ Rejected immediately     |
| Binary file (image simulation)| 25,600 byte binary           | ✅ Encrypts & restores      |
