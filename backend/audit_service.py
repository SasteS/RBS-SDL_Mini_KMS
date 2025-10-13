from sqlalchemy.orm import Session

def log_action(db: Session, action: str, key_id: int = None, details: str = None):
    from database import AuditLog
    entry = AuditLog(key_id=key_id, action=action, details=details)
    db.add(entry)
    db.commit()