import secrets
from datetime import datetime, timedelta
from app.core.database import api_keys_collection

async def create_api_key(user_id: str, scope: list[str], days: int):
    key_id = secrets.token_hex(16)
    key_secret = secrets.token_hex(32)
    expires_at = datetime.utcnow() + timedelta(days=days)

    doc = {
        "key_id": key_id,
        "user_id": user_id,
        "key_secret": key_secret,
        "scope": scope,
        "expires_at": expires_at,
        "revoked": False,
        "created_at": datetime.utcnow()
    }

    result = await api_keys_collection.insert_one(doc)
    return str(result.inserted_id), key_secret, expires_at
