# crypto_service.py
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from fastapi import HTTPException

# # MASTER_KEY should be provided by environment variable or default for testing
# MASTER_KEY_B64 = os.environ.get("MASTER_KEY_B64")
# if not MASTER_KEY_B64:
#     # WARNING: for real deployments generate your own 32-byte key and set env var
#     MASTER_KEY_B64 = base64.b64encode(os.urandom(32)).decode()
# MASTER_KEY = base64.b64decode(MASTER_KEY_B64)
# if len(MASTER_KEY) != 32:
#     raise RuntimeError("MASTER_KEY must be 32 bytes after base64 decoding")
from dotenv import load_dotenv
load_dotenv()

MASTER_KEY_B64 = os.getenv("MASTER_KEY_B64")
if not MASTER_KEY_B64:
    raise RuntimeError("MASTER_KEY_B64 not set. Please define it in .env")
MASTER_KEY = base64.b64decode(MASTER_KEY_B64)


# ------------------- Master-key AES-GCM wrap/unwrap -------------------
def aesgcm_encrypt(master_key: bytes, plaintext: bytes) -> str:
    aesgcm = AESGCM(master_key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ct).decode()

def aesgcm_decrypt(master_key: bytes, b64: str) -> bytes:
    try:
        data = base64.b64decode(b64)
    except Exception:
        raise HTTPException(400, "invalid base64")
    if len(data) < 13:
        raise HTTPException(400, "ciphertext too short")
    nonce, ct = data[:12], data[12:]
    aesgcm = AESGCM(master_key)
    try:
        return aesgcm.decrypt(nonce, ct, None)
    except Exception:
        raise HTTPException(400, "decryption failed or auth failed")

# ------------------- Key generation -------------------
def create_symmetric_key(bits: int = 256):
    if bits != 256:
        raise HTTPException(400, "Only 256-bit supported in this demo")
    key = os.urandom(bits // 8)  # raw key bytes
    wrapped = aesgcm_encrypt(MASTER_KEY, key)  # store wrapped by master key
    return {"raw": key, "wrapped_b64": wrapped, "algorithm": f"AES-{bits}"}

def create_asymmetric_key(bits: int = 2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    wrapped_priv = aesgcm_encrypt(MASTER_KEY, priv_der)
    return {"private_wrapped_b64": wrapped_priv, "public_b64": base64.b64encode(pub_der).decode(), "algorithm": f"RSA-{bits}"}

# ------------------- AES encryption/decryption using raw key bytes -------------------
def encrypt_with_aes_raw(key_bytes: bytes, plaintext: str) -> str:
    if len(key_bytes) != 32:
        raise HTTPException(400, "AES key must be 32 bytes")
    aesgcm = AESGCM(key_bytes)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()

def decrypt_with_aes_raw(key_bytes: bytes, ciphertext_b64: str) -> str:
    if len(key_bytes) != 32:
        raise HTTPException(400, "AES key must be 32 bytes")
    try:
        data = base64.b64decode(ciphertext_b64)
    except Exception:
        raise HTTPException(400, "invalid base64 ciphertext")
    nonce, ct = data[:12], data[12:]
    aesgcm = AESGCM(key_bytes)
    try:
        pt = aesgcm.decrypt(nonce, ct, None)
        return pt.decode()
    except Exception:
        raise HTTPException(400, "AES decryption failed or integrity check failed")

# ------------------- RSA encryption/decryption using DER keys -------------------
def encrypt_with_rsa_public_der(pub_der: bytes, plaintext: str) -> str:
    pub = serialization.load_der_public_key(pub_der)
    ct = pub.encrypt(
        plaintext.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return base64.b64encode(ct).decode()

def decrypt_with_rsa_private_der(priv_der: bytes, ciphertext_b64: str) -> str:
    try:
        ct = base64.b64decode(ciphertext_b64)
    except Exception:
        raise HTTPException(400, "invalid base64 ciphertext")
    priv = serialization.load_der_private_key(priv_der, password=None)
    try:
        pt = priv.decrypt(ct, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        return pt.decode()
    except Exception:
        raise HTTPException(400, "RSA decryption failed")

# ------------------- Helpers to unwrap stored values -------------------
def unwrap_symmetric_from_record(encrypted_secret_b64: str) -> bytes:
    # encrypted_secret_b64 contains AES-wrapped raw key
    return aesgcm_decrypt(MASTER_KEY, encrypted_secret_b64)

def unwrap_private_der_from_record(encrypted_secret_b64: str) -> bytes:
    # encrypted_secret_b64 contains wrapped private DER
    return aesgcm_decrypt(MASTER_KEY, encrypted_secret_b64)
