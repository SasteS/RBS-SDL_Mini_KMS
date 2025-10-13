# auth.py
from fastapi import Header, HTTPException

# Simple role-permission map
ROLE_PERMISSIONS = {
    "admin": ["create_key", "list_keys", "rotate_key", "encrypt", "decrypt", "activity_logs"],
    "user": ["list_keys", "encrypt", "decrypt"]
}

def authorize(action: str):
    async def wrapper(x_role: str = Header(None)):
        print(f"Authorizing role={x_role} for action={action}")
        if not x_role:
            raise HTTPException(400, "Missing X-Role header")
        if x_role not in ROLE_PERMISSIONS:
            raise HTTPException(403, f"Invalid role: {x_role}")
        if action not in ROLE_PERMISSIONS[x_role]:
            raise HTTPException(403, f"Role '{x_role}' not allowed to perform '{action}'")
        return x_role
    return wrapper
