from pydantic import BaseModel

class ProfileResponse(BaseModel):
    user_id: str
    display_name: str
    timezone: str
    language: str

class ProfileUpdateRequest(BaseModel):
    display_name: str
    timezone: str
    language: str
