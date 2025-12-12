# app/routers/me.py

from fastapi import APIRouter, Depends, HTTPException
from app.core.security import get_current_user
from app.core.database import profiles_collection
from app.models.profile import ProfileResponse, ProfileUpdateRequest
from app.services.audit_service import log_audit
from app.core.permissions import require_scope   # API-KEY SCOPE CHECK

router = APIRouter(prefix="/me", tags=["Me"])


# ---------------------------------------------------
# GET PROFILE (JWT)
# ---------------------------------------------------
@router.get("/profile", response_model=ProfileResponse)
async def get_profile(current=Depends(get_current_user)):
    profile = await profiles_collection.find_one({"user_id": current.user_id})

    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found")

    profile.pop("_id", None)
    return profile


# ---------------------------------------------------
# UPDATE PROFILE (JWT)
# ---------------------------------------------------
@router.put("/profile")
async def update_profile(payload: ProfileUpdateRequest, current=Depends(get_current_user)):
    result = await profiles_collection.update_one(
        {"user_id": current.user_id},
        {"$set": payload.dict()}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Profile not found")

    audit_id = await log_audit(
        "PROFILE_UPDATED",
        current.user_id,
        payload.dict()
    )

    return {"audit_id": audit_id}


# ---------------------------------------------------
# MACHINE-TO-MACHINE ACCESS USING API KEY (NO JWT)
# ---------------------------------------------------
@router.get("/secure/profile-via-key")
async def get_profile_via_api_key(
    principal=Depends(require_scope("read:logs"))
):
    # This does NOT read profile data — it validates API key access.
    # You can expand this to fetch a real profile if required.
    return {
        "message": "Access granted via API Key",
        "user_id": principal.user_id,
        "scope": principal.scope
    }


# ---------------------------------------------------
# DELETE PROFILE (JWT)
# ---------------------------------------------------
@router.delete("/profile")
async def delete_profile(current=Depends(get_current_user)):
    result = await profiles_collection.delete_one({"user_id": current.user_id})

    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Profile not found")

    await log_audit("PROFILE_DELETED", current.user_id, {})
    return {"message": "Profile deleted"}


# ---------------------------------------------------
# DELETE PREFERENCES (JWT)
# ---------------------------------------------------
@router.delete("/preferences")
async def delete_preferences(current=Depends(get_current_user)):
    result = await profiles_collection.update_one(
        {"user_id": current.user_id},
        {"$unset": {"preferences": ""}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Profile not found")

    await log_audit("PREFERENCES_DELETED", current.user_id, {})
    return {"message": "Preferences deleted"}