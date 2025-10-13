# app.py
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
import base64

from database import SessionLocal, KeyRecord  # your database module (SQLAlchemy)
import crypto_service as crypto
from audit_service import log_action
from auth import authorize

app = FastAPI(title="Mini KMS (AES + RSA encrypt/decrypt)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5500"], # allow_origins=["*"],  # or ["http://127.0.0.1:5500"] if using Live Server
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- request models ----------
class CreateSymRequest(BaseModel):
    name: str
    bits: int = 256

class CreateAsymRequest(BaseModel):
    name: str
    bits: int = 2048

class EncryptRequest(BaseModel):
    key_id: int
    algorithm: str  # "AES-GCM-256" or "RSA-OAEP"
    plaintext: str

class DecryptRequest(BaseModel):
    key_id: int
    algorithm: str  # "AES-GCM-256" or "RSA-OAEP"
    ciphertext_b64: str

# ---------- DB dependency ----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------- endpoints ----------
@app.post("/keys/symmetric")
def create_symmetric(body: CreateSymRequest, db: Session = Depends(get_db), role: str = Depends(authorize("create_key"))):
    data = crypto.create_symmetric_key(body.bits)
    rec = KeyRecord(name=body.name, kind="SYMMETRIC", algorithm=data["algorithm"], encrypted_secret=data["wrapped_b64"])
    db.add(rec)
    db.commit()
    db.refresh(rec)

    log_action(db, "CREATE_SYMMETRIC", rec.id, f"Created AES-{body.bits} key named {body.name}")
    return {"id": rec.id, "name": rec.name, "algorithm": rec.algorithm}

@app.post("/keys/asymmetric")
def create_asymmetric(body: CreateAsymRequest, db: Session = Depends(get_db), role: str = Depends(authorize("create_key"))):
    data = crypto.create_asymmetric_key(body.bits)
    rec = KeyRecord(name=body.name, kind="ASYMMETRIC", algorithm=data["algorithm"], encrypted_secret=data["private_wrapped_b64"], public_key=data["public_b64"])
    db.add(rec)
    db.commit()
    db.refresh(rec)

    log_action(db, "CREATE_ASYMMETRIC", rec.id, f"Created RSA-{body.bits} key named {body.name}")
    return {"id": rec.id, "name": rec.name, "algorithm": rec.algorithm}

@app.get("/keys")
def list_keys(db: Session = Depends(get_db), role: str = Depends(authorize("list_keys"))):
    rows = db.query(KeyRecord).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "kind": r.kind,
            "algorithm": r.algorithm,
            "version": r.version,
            "is_active": r.is_active,
            "has_public": bool(r.public_key)
        }
        for r in rows
    ]

@app.post("/encrypt")
def encrypt(req: EncryptRequest, db: Session = Depends(get_db), role: str = Depends(authorize("encrypt"))):
    rec = db.query(KeyRecord).filter(KeyRecord.id == req.key_id).first()
    if not rec:
        raise HTTPException(404, "Key not found")

    algo = req.algorithm.upper()
    if algo == "AES-GCM-256":
        if rec.kind != "SYMMETRIC":
            raise HTTPException(400, "Key is not symmetric")
        raw = crypto.unwrap_symmetric_from_record(rec.encrypted_secret)
        ct_b64 = crypto.encrypt_with_aes_raw(raw, req.plaintext)
    elif algo == "RSA-OAEP":
        if rec.kind != "ASYMMETRIC":
            raise HTTPException(400, "Key is not asymmetric")
        pub_der = base64.b64decode(rec.public_key)
        ct_b64 = crypto.encrypt_with_rsa_public_der(pub_der, req.plaintext)
    else:
        raise HTTPException(400, "Unsupported algorithm")

    log_action(db, "ENCRYPT", rec.id, f"Encrypted text using {rec.algorithm}")
    return {"ciphertext_b64": ct_b64, "algorithm": algo}

@app.post("/decrypt")
def decrypt(req: DecryptRequest, db: Session = Depends(get_db), role: str = Depends(authorize("decrypt"))):
    rec = db.query(KeyRecord).filter(KeyRecord.id == req.key_id).first()
    if not rec:
        raise HTTPException(404, "Key not found")
   
    algo = req.algorithm.upper()
    if algo == "AES-GCM-256":
        if rec.kind != "SYMMETRIC":
            raise HTTPException(400, "Key is not symmetric")
        raw = crypto.unwrap_symmetric_from_record(rec.encrypted_secret)
        plaintext = crypto.decrypt_with_aes_raw(raw, req.ciphertext_b64)     
    elif algo == "RSA-OAEP":
        if rec.kind != "ASYMMETRIC":
            raise HTTPException(400, "Key is not asymmetric")
        # unwrap private key and use it to decrypt
        priv_der = crypto.unwrap_private_der_from_record(rec.encrypted_secret)
        plaintext = crypto.decrypt_with_rsa_private_der(priv_der, req.ciphertext_b64)
    else:
        raise HTTPException(400, "Unsupported algorithm")

    log_action(db, "DECRYPT", rec.id, f"Decrypted text using {rec.algorithm}")
    return {"plaintext": plaintext, "algorithm": algo}

@app.post("/keys/{key_id}/rotate")
def rotate_key(key_id: int, db: Session = Depends(get_db), role: str = Depends(authorize("rotate_key"))):
    old_key = db.query(KeyRecord).filter(KeyRecord.id == key_id, KeyRecord.is_active == True).first()
    if not old_key:
        raise HTTPException(404, "Active key not found")

    if old_key.kind == "SYMMETRIC":
        new_data = crypto.create_symmetric_key(256)
        new_record = KeyRecord(
            name=old_key.name,
            kind="SYMMETRIC",
            algorithm=new_data["algorithm"],
            encrypted_secret=new_data["wrapped_b64"],
            version=old_key.version + 1,
            is_active=True
        )
    else:
        new_data = crypto.create_asymmetric_key(2048)
        new_record = KeyRecord(
            name=old_key.name,
            kind="ASYMMETRIC",
            algorithm=new_data["algorithm"],
            encrypted_secret=new_data["private_wrapped_b64"],
            public_key=new_data["public_b64"],
            version=old_key.version + 1,
            is_active=True
        )

    # deactivate the old key
    old_key.is_active = False
    db.add(new_record)
    db.commit()
    db.refresh(new_record)

    log_action(db, "ROTATE", key_id=new_record.id, details=f"Rotated key '{old_key.name}' from version {old_key.version} to version {new_record.version}")
    return {"message": "Key rotated successfully", "new_version": new_record.version}

@app.get("/logs")
def list_logs(db: Session = Depends(get_db), role: str = Depends(authorize("activity_logs"))):
    from database import AuditLog
    rows = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).all()
    return [
        {"id": r.id, "key_id": r.key_id, "action": r.action, "timestamp": r.timestamp.isoformat(), "details": r.details}
        for r in rows
    ]
