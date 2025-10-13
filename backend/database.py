# database.py
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, Boolean, ForeignKey
from sqlalchemy.orm import sessionmaker, declarative_base
from datetime import datetime

DATABASE_URL = "sqlite:///./data/keys.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class KeyRecord(Base):
    __tablename__ = "keys"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    kind = Column(String)           # "SYMMETRIC" or "ASYMMETRIC"
    algorithm = Column(String)
    encrypted_secret = Column(Text)
    public_key = Column(Text, nullable=True)
    version = Column(Integer, default=1)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    key_id = Column(Integer, ForeignKey("keys.id"), nullable=True)
    action = Column(String, nullable=False)        # e.g. CREATE, ROTATE, ENCRYPT, DECRYPT
    timestamp = Column(DateTime, default=datetime.utcnow)
    details = Column(String, nullable=True)

Base.metadata.create_all(bind=engine)
