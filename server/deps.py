from typing import Optional
from fastapi import Header, HTTPException, Request
from pydantic import BaseModel

from server.config import settings
from server.services.crypto import token_fingerprint
from server.database import get_db
from server.models import Session as SessionModel


class TokenPayload(BaseModel):
    sub: str
    scope: list[str]
    iat: int
    exp: int
    jti: str
    alg: str


def require_token(
    request: Request,
    authorization: Optional[str] = Header(None),
    required_scope: Optional[str] = None
) -> TokenPayload:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")

    token = authorization.removeprefix("Bearer ")

    # Verify via token authority
    try:
        payload_dict = request.app.state.token_authority.verify_token(token)
    except ValueError as e:
        raise HTTPException(401, str(e))

    payload = TokenPayload(**payload_dict)

    if required_scope and required_scope not in payload.scope:
        raise HTTPException(403, f"Required scope: {required_scope}")

    return payload


def require_admin(request: Request, authorization: Optional[str] = Header(None)) -> TokenPayload:
    return require_token(request, authorization, "admin")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class RateLimitExceeded(HTTPException):
    def __init__(self, retry_after: int):
        super().__init__(
            429,
            "Rate limit exceeded",
            headers={"Retry-After": str(retry_after)}
        )


def check_rate_limit(request: Request, limiter, key: str = None):
    ip = key or get_client_ip(request)
    if not limiter.check(ip):
        raise RateLimitExceeded(limiter.retry_after(ip))