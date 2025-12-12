from datetime import datetime
from fastapi import Header, HTTPException
from app.core.database import api_keys_collection


class ApiKeyPrincipal:
    def __init__(self, user_id: str, scope: list[str]):
        self.user_id = user_id
        self.scope = scope


async def get_api_key_principal(x_api_key: str = Header(..., alias="x-api-key")):

    api_key = await api_keys_collection.find_one(
        {"key_secret": x_api_key}
    )

    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )

    if api_key["expires_at"] < datetime.utcnow():
        raise HTTPException(
            status_code=401,
            detail="API key expired"
        )

    return ApiKeyPrincipal(
        user_id=api_key["user_id"],
        scope=api_key["scope"]
    )
