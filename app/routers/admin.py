# app/routers/admin.py

from fastapi import APIRouter, Depends, HTTPException
from app.core.security import get_current_user
from app.core.database import users_collection, profiles_collection
from app.services.audit_service import log_audit
from pydantic import BaseModel
from datetime import datetime
import uuid

router = APIRouter(prefix="/admin", tags=["Admin"])


# -----------------------------
# Helper: enforce admin access
# -----------------------------
def admin_only(current):
    if current.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return current


# -----------------------------
# Create User (Admin)
# -----------------------------
class AdminCreateUser(BaseModel):
    email: str
    password: str
    role: str = "user"


@router.post("/users")
async def create_user(payload: AdminCreateUser, current=Depends(get_current_user)):
    admin_only(current)

    # Check existing user
    existing = await users_collection.find_one({"email": payload.email})
    if existing:
        raise HTTPException(status_code=409, detail="User already exists")

    # Hash password
    from app.core.security import hash_password
    hashed = hash_password(payload.password)

    user_id = f"user_{uuid.uuid4().hex[:8]}"

    user_doc = {
        "user_id": user_id,
        "email": payload.email,
        "hashed_password": hashed,
        "role": payload.role,
        "created_at": datetime.utcnow(),
        "employment_status": "ACTIVE"
    }

    await users_collection.insert_one(user_doc)

    # Create basic profile record
    await profiles_collection.insert_one({
        "user_id": user_id,
        "display_name": payload.email.split("@")[0],
        "timezone": "Asia/Kolkata",
        "language": "en",
    })

    audit_id = await log_audit("ADMIN_USER_CREATED", current.user_id, {"target": user_id})

    return {"user_id": user_id, "audit_id": audit_id}


# -----------------------------
# List Users (Admin)
# -----------------------------
@router.get("/users")
async def list_users(current=Depends(get_current_user)):
    admin_only(current)

    cursor = users_collection.find({})
    users = []
    async for u in cursor:
        u.pop("_id", None)
        u.pop("hashed_password", None)
        users.append(u)

    return users


# -----------------------------
# Get user details (Admin)
# -----------------------------
@router.get("/users/{user_id}")
async def get_user(user_id: str, current=Depends(get_current_user)):
    admin_only(current)

    user = await users_collection.find_one({"user_id": user_id})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.pop("_id", None)
    user.pop("hashed_password", None)
    return user


# -----------------------------
# Update user fields (Admin)
# -----------------------------
@router.put("/users/{user_id}")
async def update_user(user_id: str, payload: dict, current=Depends(get_current_user)):
    admin_only(current)

    # Never allow password update here
    payload.pop("password", None)
    payload.pop("hashed_password", None)

    result = await users_collection.update_one(
        {"user_id": user_id},
        {"$set": payload}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="User not found")

    audit_id = await log_audit("ADMIN_USER_UPDATED", current.user_id, {"target": user_id})

    return {"message": "User updated", "audit_id": audit_id}


# -----------------------------
# Suspend user (Admin)
# -----------------------------
@router.post("/users/{user_id}/suspend")
async def suspend_user(user_id: str, current=Depends(get_current_user)):
    admin_only(current)

    result = await users_collection.update_one(
        {"user_id": user_id},
        {"$set": {"employment_status": "SUSPENDED"}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="User not found")

    audit_id = await log_audit("USER_SUSPENDED", current.user_id, {"target": user_id})
    return {"audit_id": audit_id}


# -----------------------------
# Activate user (Admin)
# -----------------------------
@router.post("/users/{user_id}/activate")
async def activate_user(user_id: str, current=Depends(get_current_user)):
    admin_only(current)

    result = await users_collection.update_one(
        {"user_id": user_id},
        {"$set": {"employment_status": "ACTIVE"}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="User not found")

    audit_id = await log_audit("USER_ACTIVATED", current.user_id, {"target": user_id})
    return {"audit_id": audit_id}


# -----------------------------
# Assign new role (Admin)
# -----------------------------
class AssignRole(BaseModel):
    role: str


@router.post("/users/{user_id}/roles")
async def assign_role(user_id: str, payload: AssignRole, current=Depends(get_current_user)):
    admin_only(current)

    result = await users_collection.update_one(
        {"user_id": user_id},
        {"$set": {"role": payload.role}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="User not found")

    audit_id = await log_audit(
        "ROLE_ASSIGNED",
        current.user_id,
        {"target": user_id, "role": payload.role}
    )

    return {"audit_id": audit_id}


# -----------------------------
# Remove role (Admin → revert to "user")
# -----------------------------
@router.delete("/users/{user_id}/roles/{role}")
async def remove_role(user_id: str, role: str, current=Depends(get_current_user)):
    admin_only(current)

    result = await users_collection.update_one(
        {"user_id": user_id},
        {"$set": {"role": "user"}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="User not found")

    audit_id = await log_audit(
        "ROLE_REMOVED",
        current.user_id,
        {"target": user_id, "removed_role": role}
    )

    return {"audit_id": audit_id}
