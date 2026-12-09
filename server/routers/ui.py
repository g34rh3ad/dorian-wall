import json
import time

from fastapi import APIRouter, Request, Depends, Header, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pathlib import Path

from server.config import settings
from server.deps import require_token, get_client_ip
from server.services.crypto import KEM_ALG, SIG_ALG
from server.database import get_db
from server.models import Account, Session as SessionModel

router = APIRouter(tags=["ui"])

# Templates
templates_dir = Path(__file__).parent.parent / "templates"
templates = Jinja2Templates(directory=str(templates_dir))


def get_current_user(request: Request, authorization: str = Header(None)):
    """Optional auth for UI pages."""
    token = _get_request_token(request, authorization)
    if token:
        try:
            return request.app.state.token_authority.verify_token(token)
        except Exception:
            return None

    # The signed API token is too large for browser cookie limits. The auth
    # endpoint stores its SHA-256 fingerprint in this short HttpOnly cookie.
    session_fingerprint = request.cookies.get("auth_session")
    if not session_fingerprint:
        return None

    with get_db() as db:
        session = db.query(SessionModel).filter(
            SessionModel.token_hash == session_fingerprint,
            SessionModel.revoked.is_(False),
            SessionModel.expires_at > int(time.time()),
        ).first()
        if not session:
            return None
        try:
            scope = json.loads(session.scope)
        except (TypeError, json.JSONDecodeError):
            return None
        return {"sub": session.account_id, "scope": scope}


def _get_request_token(request: Request, authorization: str = None):
    if authorization and authorization.startswith("Bearer "):
        return authorization.removeprefix("Bearer ")
    return None


@router.get("/ui", response_class=HTMLResponse)
async def ui_root(request: Request, user=Depends(get_current_user)):
    """Landing page - redirects to drive if authenticated."""
    if user:
        if "admin" in user.get("scope", []):
            return RedirectResponse(url="/admin", status_code=303)
        return templates.TemplateResponse("drive.html", {"request": request, "user": user})
    return templates.TemplateResponse("landing.html", {"request": request})


@router.get("/ui/login", response_class=HTMLResponse)
async def ui_login(request: Request):
    with get_db() as db:
        admin_account_ids = [row[0] for row in db.query(Account.account_id).filter(Account.is_admin.is_(True)).all()]
    return templates.TemplateResponse("login.html", {
        "request": request,
        "admin_account_ids": admin_account_ids,
    })


@router.get("/ui/register", response_class=HTMLResponse)
async def ui_register(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})


@router.get("/ui/security", response_class=HTMLResponse)
async def ui_security(request: Request):
    return templates.TemplateResponse("security.html", {"request": request})


@router.get("/ui/drive", response_class=HTMLResponse)
async def ui_drive(request: Request, authorization: str = Header(None)):
    user = get_current_user(request, authorization)
    if not user:
        raise HTTPException(401, "Not authenticated")
    return templates.TemplateResponse("drive.html", {"request": request, "user": user})


@router.get("/ui/settings", response_class=HTMLResponse)
async def ui_settings(request: Request, authorization: str = Header(None)):
    user = get_current_user(request, authorization)
    if not user:
        raise HTTPException(401, "Not authenticated")
    return templates.TemplateResponse("settings.html", {"request": request, "user": user})


@router.get("/admin", response_class=HTMLResponse)
async def ui_admin(request: Request, authorization: str = Header(None)):
    user = get_current_user(request, authorization)
    if not user:
        raise HTTPException(401, "Not authenticated")
    if "admin" not in user.get("scope", []):
        raise HTTPException(403, "Admin access required")
    return templates.TemplateResponse("admin.html", {"request": request, "user": user})


# HTMX partials for dynamic UI
@router.get("/ui/partials/file-list", response_class=HTMLResponse)
async def partial_file_list(request: Request, folder_id: str = None, authorization: str = Header(None)):
    """Return file list partial for HTMX."""
    payload = require_token(request, authorization, "drive:read")
    from server.services.storage import list_files, list_folders
    files = list_files(payload.sub, folder_id)
    folders = list_folders(payload.sub, folder_id)
    return templates.TemplateResponse("partials/file_list.html", {
        "request": request,
        "files": files,
        "folders": folders,
        "current_folder": folder_id,
    })


@router.get("/ui/partials/shared-files", response_class=HTMLResponse)
async def partial_shared_files(request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    from server.services.storage import list_shared_with_me
    files = list_shared_with_me(payload.sub)
    return templates.TemplateResponse("partials/shared_files.html", {
        "request": request,
        "files": files,
    })


@router.get("/ui/partials/file-versions/{file_id}", response_class=HTMLResponse)
async def partial_file_versions(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    from server.services.storage import get_file, list_versions
    file_meta = get_file(file_id)
    if not file_meta or (file_meta.owner != payload.sub):
        from server.database import get_db
        from server.models import Share
        with get_db() as db:
            if not db.query(Share).filter(Share.file_id == file_id, Share.shared_with == payload.sub).first():
                raise HTTPException(403, "Not your file")
    versions = list_versions(file_meta.group_id) if file_meta else []
    return templates.TemplateResponse("partials/file_versions.html", {
        "request": request,
        "versions": versions,
        "file_id": file_id,
    })


@router.get("/ui/partials/file-shares/{file_id}", response_class=HTMLResponse)
async def partial_file_shares(file_id: str, request: Request, authorization: str = Header(None)):
    payload = require_token(request, authorization, "drive:read")
    from server.services.storage import get_file, list_shares
    file_meta = get_file(file_id)
    if not file_meta or file_meta.owner != payload.sub:
        raise HTTPException(403, "Only owner can view shares")
    shares = list_shares(file_id, payload.sub)
    return templates.TemplateResponse("partials/file_shares.html", {
        "request": request,
        "shares": shares,
        "file_id": file_id,
    })
