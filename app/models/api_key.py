from pydantic import BaseModel
from datetime import datetime

class ApiKeyCreateRequest(BaseModel):
    scope: list[str]
    expires_in_days: int

class ApiKeyItem(BaseModel):
    key_id: str
    scope: list[str]
    expires_at: datetime
