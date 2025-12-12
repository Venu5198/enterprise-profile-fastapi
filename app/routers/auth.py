import uuid
from datetime import datetime
from fastapi import APIRouter, HTTPException
from app.core.database import users_collection, profiles_collection
from app.models.user import UserCreate, UserLogin
from app.core.security import hash_password, verify_password, create_access_token

router = APIRouter(prefix="/auth", tags=["Auth"])

# ✅ REGISTER (OPTIONAL BUT USEFUL)
@router.post("/register")
async def register(user: UserCreate):
    existing = await users_collection.find_one({"email": user.email})
    if existing:
        raise HTTPException(status_code=409, detail="User already exists")

    user_id = f"user_{uuid.uuid4().hex[:8]}"
    hashed = hash_password(user.password)

    user_doc = {
        "user_id": user_id,
        "email": user.email,
        "hashed_password": hashed,
        "role": "user",
        "created_at": datetime.utcnow()
    }

    await users_collection.insert_one(user_doc)

    # ✅ AUTO CREATE PROFILE
    profile_doc = {
        "user_id": user_id,
        "display_name": user.email.split("@")[0],
        "timezone": "Asia/Kolkata",
        "language": "en"
    }
    await profiles_collection.insert_one(profile_doc)

    return {"message": "User registered successfully", "user_id": user_id}

# ✅ LOGIN + JWT GENERATION
@router.post("/login")
async def login(payload: UserLogin):
    user = await users_collection.find_one({"email": payload.email})

    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not verify_password(payload.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token({
        "sub": user["user_id"],
        "role": user["role"]
    })

    return {
        "access_token": token,
        "token_type": "bearer",
        "user_id": user["user_id"],
        "role": user["role"]
    }
    