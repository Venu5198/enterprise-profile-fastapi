# app/routers/api_keys.py

from fastapi import APIRouter, Depends, HTTPException
from datetime import datetime
from app.models.api_key import ApiKeyCreateRequest
from app.core.security import get_current_user
from app.core.database import api_keys_collection
from app.services.api_key_service import create_api_key
from app.services.audit_service import log_audit

router = APIRouter(prefix="/me/api-keys", tags=["API Keys"])


# -------------------------------------------------------
# CREATE API KEY (JWT)
# -------------------------------------------------------
@router.post("")
async def create_key(payload: ApiKeyCreateRequest, current=Depends(get_current_user)):

    if payload.expires_in_days <= 0:
        raise HTTPException(
            status_code=400,
            detail="expires_in_days must be greater than 0"
        )

    key_id, secret, expires = await create_api_key(
        current.user_id,
        payload.scope,
        payload.expires_in_days
    )

    audit_id = await log_audit(
        "API_KEY_CREATED",
        current.user_id,
        {"key_id": key_id, "scope": payload.scope}
    )

    return {
        "key_id": key_id,
        "key_secret": secret,
        "expires_at": expires.isoformat(),
        "audit_id": audit_id
    }


# -------------------------------------------------------
# LIST API KEYS (no secrets)
# -------------------------------------------------------
@router.get("")
async def list_api_keys(current=Depends(get_current_user)):
    cursor = api_keys_collection.find({
        "user_id": current.user_id,
        "revoked": {"$ne": True}
    })

    keys = []

    async for doc in cursor:
        doc.pop("_id", None)
        doc.pop("key_secret", None)
        # Ensure key_id is returned
        if "key_id" not in doc:
            continue
        if isinstance(doc.get("expires_at"), datetime):
            doc["expires_at"] = doc["expires_at"].isoformat()
        keys.append(doc)

    return keys



# -------------------------------------------------------
# ROTATE API KEY (JWT)
# -------------------------------------------------------
@router.post("/{key_id}/rotate")
async def rotate_key(key_id: str, current=Depends(get_current_user)):
    doc = await api_keys_collection.find_one({
        "key_id": key_id,
        "user_id": current.user_id,
        "revoked": {"$ne": True}
    })

    if not doc:
        raise HTTPException(status_code=404, detail="API key not found")

    # NEW SECRET
    import secrets
    new_secret = secrets.token_hex(32)

    # Keep same expiration or add same duration?  
    # Here: retain expiration
    expires_at = doc["expires_at"]

    await api_keys_collection.update_one(
        {"key_id": key_id},
        {"$set": {"key_secret": new_secret}}
    )

    audit_id = await log_audit(
        "API_KEY_ROTATED",
        current.user_id,
        {"key_id": key_id}
    )

    return {
        "key_id": key_id,
        "key_secret": new_secret,
        "expires_at": expires_at.isoformat(),
        "audit_id": audit_id
    }


# -------------------------------------------------------
# REVOKE API KEY (soft delete)
# -------------------------------------------------------
@router.delete("/{key_id}")
async def revoke_key(key_id: str, current=Depends(get_current_user)):
    result = await api_keys_collection.update_one(
        {"key_id": key_id, "user_id": current.user_id},
        {"$set": {"revoked": True}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="API key not found")

    audit_id = await log_audit(
        "API_KEY_REVOKED",
        current.user_id,
        {"key_id": key_id}
    )

    return {"message": "API key revoked", "audit_id": audit_id}


# -------------------------------------------------------
# HARD DELETE API KEY (permanent)
# -------------------------------------------------------
@router.delete("/{key_id}/force")
async def delete_api_key(key_id: str, current=Depends(get_current_user)):
    result = await api_keys_collection.delete_one(
        {"key_id": key_id, "user_id": current.user_id}
    )

    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="API key not found")

    audit_id = await log_audit(
        "API_KEY_DELETED",
        current.user_id,
        {"key_id": key_id}
    )

    return {"message": "API key permanently deleted", "audit_id": audit_id}
