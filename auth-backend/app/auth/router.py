from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.auth.schemas import (
    ErrorBody,
    ErrorResponse,
    LoginRequest,
    TokenResponse,
)
from app.auth.service import AuthService, InvalidCredentialsError

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid credentials",
        },
    },
    operation_id="loginUser",
    summary="Authenticate with email and password",
)
def login(
    body: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse | JSONResponse:
    """Exchange a valid email/password pair for a short-lived JWT access token.

    Login failures always return the same 401 body regardless of whether
    the email exists, preventing account enumeration (NFR-03).
    """
    service = AuthService(db)
    try:
        access_token = service.login(email=body.email, password=body.password)
    except InvalidCredentialsError:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content=ErrorResponse(
                error=ErrorBody(
                    code="INVALID_CREDENTIALS",
                    message="Invalid email or password.",
                )
            ).model_dump(),
        )
    return TokenResponse(access_token=access_token)
