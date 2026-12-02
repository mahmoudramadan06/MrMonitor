"""Auth and authorization dependencies."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select

from ..db import SessionLocal, User
from ..rbac import flags_for
from ..security import decode_jwt


def get_current_user(request: Request, authorization: str | None = Header(default=None)) -> dict:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing_token")
    claims = decode_jwt(token)
    if not claims:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token")
    # a deactivated or deleted user loses access immediately, not at token expiry
    session = SessionLocal()
    try:
        user = session.scalar(select(User).where(User.username == claims.get("sub", "")))
        if user is None or not user.active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="account_inactive")
        # role and flags come from the live DB row, never from the (stale) token
        claims["role"] = user.role
        claims["flags"] = flags_for(user.role, user.permissions)
    finally:
        session.close()
    return claims


def require_flag(flag: str) -> Callable[..., dict]:
    """Gate an endpoint on an RBAC flag. Denials are 403 and audited."""

    def dep(request: Request, claims: dict = Depends(get_current_user)) -> dict:
        if not claims.get("flags", {}).get(flag, False):
            _audit_denial(request, claims, flag)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"forbidden: requires {flag} (role {claims.get('role')})")
        return claims

    return dep


def require_role(*roles: str) -> Callable[..., dict]:
    """Gate an endpoint on role membership. Denials are 403 and audited."""

    def dep(request: Request, claims: dict = Depends(get_current_user)) -> dict:
        if claims.get("role") not in roles:
            _audit_denial(request, claims, "role:" + ",".join(roles))
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"forbidden: requires role {'/'.join(roles)}")
        return claims

    return dep


def _audit_denial(request: Request, claims: dict, needed: str) -> None:
    from ..db import audit  # deferred: audit() lives in db.py

    session = SessionLocal()
    try:
        audit(session, actor=claims.get("sub", "?"), actor_type="user", action="authz.denied",
              params={"needed": needed, "path": str(request.url.path)},
              result="denied", ip=client_ip(request))
        session.commit()
    finally:
        session.close()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
