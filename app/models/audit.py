from pydantic import BaseModel
from datetime import datetime

class AuditEvent(BaseModel):
    action: str
    changed_by: str
    timestamp: datetime
    details: dict
