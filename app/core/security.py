from datetime import datetime, timedelta, timezone

# pyrefly: ignore [missing-import]
import jwt

# pyrefly: ignore [missing-import]
from argon2 import PasswordHasher

from app.core.config import settings


# --------------------------------------------------
# Password hashing
# --------------------------------------------------

password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """
    Hash a plain-text password using Argon2.
    """
    return password_hasher.hash(password)


def verify_password(
    password: str,
    password_hash: str,
) -> bool:
    """
    Verify a plain-text password against an Argon2 hash.
    """
    try:
        password_hasher.verify(
            password_hash,
            password,
        )
        return True

    except Exception:
        return False


# --------------------------------------------------
# Access token
# --------------------------------------------------

def create_access_token(user_id: int) -> str:
    """
    Create a short-lived JWT access token.
    """

    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "type": "access",
        "iat": now,
        "exp": now + timedelta(
            minutes=settings.access_token_expire_minutes
        ),
    }

    return jwt.encode(
        payload,
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )


# --------------------------------------------------
# Refresh token
# --------------------------------------------------

def create_refresh_token(user_id: int) -> str:
    """
    Create a long-lived JWT refresh token.
    """

    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "type": "refresh",
        "iat": now,
        "exp": now + timedelta(
            days=settings.refresh_token_expire_days
        ),
    }

    return jwt.encode(
        payload,
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )