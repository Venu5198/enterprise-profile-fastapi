from datetime import datetime
from app.core.database import audit_collection

async def log_audit(action: str, user_id: str, details: dict):
    audit = {
        "action": action,
        "changed_by": user_id,
        "timestamp": datetime.utcnow(),
        "details": details
    }
    result = await audit_collection.insert_one(audit)
    return str(result.inserted_id)
