import hashlib
from datetime import datetime, timezone
from typing import Optional
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import OAuth2PasswordBearer, APIKeyHeader
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.db.models import User, ApiKey
from app.auth.security import decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    api_key: Optional[str] = Security(api_key_header),
    db: Session = Depends(get_db)
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # 1. Try JWT Bearer Token
    if token:
        payload = decode_access_token(token)
        if payload:
            user_email: str = payload.get("sub")
            if user_email:
                user = db.query(User).filter(User.user_email == user_email).first()
                if user and user.is_active:
                    return user

    # 2. Try X-API-Key Header
    if api_key:
        hashed_token = hashlib.sha256(api_key.encode()).hexdigest()
        key_record = db.query(ApiKey).filter(
            ApiKey.key_hash == hashed_token,
            ApiKey.is_active == True
        ).first()
        if key_record:
            if key_record.expires_at is None or key_record.expires_at > datetime.now(timezone.utc):
                user = db.query(User).filter(User.user_email == key_record.user_email).first()
                if user and user.is_active:
                    return user

    raise credentials_exception


async def get_current_active_user(current_user: User = Depends(get_current_user)) -> User:
    if not current_user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Inactive user account")
    return current_user


async def get_current_admin_user(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role not in ["superadmin", "admin"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have administrative privileges to perform this action"
        )
    return current_user

