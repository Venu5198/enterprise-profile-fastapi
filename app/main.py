from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from app.routers import auth, me, api_keys, admin

app = FastAPI(title="Enterprise Profile Service")

app.include_router(auth.router)
app.include_router(me.router)
app.include_router(api_keys.router)
app.include_router(admin.router)

@app.get("/")
def root():
    return RedirectResponse(url="/docs")

@app.get("/health")
def health():
    return {"status": "ok"}
