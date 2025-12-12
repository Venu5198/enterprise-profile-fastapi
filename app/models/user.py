from pydantic import BaseModel, EmailStr
from datetime import datetime

class UserCreate(BaseModel):
    email: EmailStr
    password: str

class UserInDB(BaseModel):
    user_id: str
    email: EmailStr
    hashed_password: str
    role: str = "user"
    created_at: datetime

class UserLogin(BaseModel):
    email: EmailStr
    password: str
