from fastapi import Depends, HTTPException
from app.core.api_key_auth import ApiKeyPrincipal, get_api_key_principal


def require_scope(required_scope: str):
    def dependency(principal: ApiKeyPrincipal = Depends(get_api_key_principal)):

        if required_scope not in principal.scope:
            raise HTTPException(
                status_code=403,
                detail="Insufficient API key scope"
            )

        return principal

    return dependency
