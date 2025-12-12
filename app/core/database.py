from motor.motor_asyncio import AsyncIOMotorClient
from app.core.config import settings

# Async MongoDB Client
client = AsyncIOMotorClient(
    settings.MONGO_URL,
    tls=True,
    tlsAllowInvalidCertificates=False
)

db = client[settings.MONGO_DB]

users_collection = db["users"]
profiles_collection = db["profiles"]
api_keys_collection = db["api_keys"]
audit_collection = db["audit_logs"]
