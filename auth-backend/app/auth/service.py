from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.models import User

_SECRET_KEY: str = os.environ["JWT_SECRET_KEY"]
_ALGORITHM: str = "HS256"
_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
    os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "15")
)
_BCRYPT_ROUNDS: int = int(os.environ.get("BCRYPT_ROUNDS", "12"))

_pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=_BCRYPT_ROUNDS,
)


class InvalidCredentialsError(Exception):
    """Raised when the email/password pair does not authenticate any account.

    Used for enumeration-resistant error handling (NFR-03): callers must
    never reveal whether the email exists or only the password is wrong.
    """


class AuthService:
    def __init__(self, db: Session) -> None:
        self._db = db

    def login(self, email: str, password: str) -> str:
        """Verify credentials and return a signed JWT access token.

        Raises InvalidCredentialsError for any mismatch so that the
        calling layer can return a single opaque error message (NFR-03).
        """
        user: Optional[User] = (
            self._db.query(User).filter(User.email == email).first()
        )
        if user is None or not _pwd_context.verify(password, user.password_hash):
            raise InvalidCredentialsError()
        return self._create_access_token(subject=str(user.id))

    @staticmethod
    def _create_access_token(subject: str) -> str:
        expire = datetime.now(timezone.utc) + timedelta(
            minutes=_ACCESS_TOKEN_EXPIRE_MINUTES
        )
        payload = {"sub": subject, "exp": expire}
        return jwt.encode(payload, _SECRET_KEY, algorithm=_ALGORITHM)
