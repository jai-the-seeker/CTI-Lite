"""Small web UI: dashboard, search, object page, feeds and allowlist. Login with an admin key."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import jobqueue, scoring, services, stix
from ..api.admin import add_allowlist_entry
from ..auth import Caller, resolve_key
from ..config import get_settings
from ..db import get_db
from ..models import AllowlistEntry, AuditLog, Source

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["verdict"] = scoring.verdict
templates.env.filters["ts"] = stix.ts

router = APIRouter(prefix="/ui", include_in_schema=False)
COOKIE = "cti_lite_key"


def ui_caller(request: Request, session: Session = Depends(get_db)) -> Caller:
    raw = request.cookies.get(COOKIE)
    caller = resolve_key(session, raw, request.client.host if request.client else None)
    if caller is None or not caller.has("admin"):
        raise HTTPException(status_code=303, headers={"Location": "/ui/login"})
    return caller


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, error: str | None = None):
    return templates.TemplateResponse(request, "login.html", {"error": error})


@router.post("/login")
def login(request: Request, key: str = Form(...), session: Session = Depends(get_db)):
    caller = resolve_key(session, key.strip(), request.client.host if request.client else None)
    if caller is None or not caller.has("admin"):
        return templates.TemplateResponse(request, "login.html", {"error": "That key is not a valid admin key."},
                                          status_code=401)
    resp = RedirectResponse("/ui/", status_code=303)
    resp.set_cookie(COOKIE, key.strip(), httponly=True, samesite="strict", secure=get_settings().secure_cookies,
                    max_age=8 * 3600)
    return resp


@router.post("/logout")
def logout():
    resp = RedirectResponse("/ui/login", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    h = services.health(session)
    recent = services.recent_indicators(session, caller, None, None, 25, 20)
    return templates.TemplateResponse(request, "dashboard.html", {"h": h, "recent": recent, "caller": caller})


@router.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = "", caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    results = services.search(session, caller, q, None, 100) if len(q.strip()) >= 2 else []
    lookups = []
    if q.strip() and stix.detect_type(q.strip()):
        lookups = services.lookup(session, caller, [{"value": q.strip()}])
    return templates.TemplateResponse(request, "search.html", {"q": q, "results": results, "lookups": lookups, "caller": caller})


@router.get("/object/{object_id}", response_class=HTMLResponse)
def object_page(request: Request, object_id: str, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    try:
        ent = services.get_entity(session, caller, object_id, 1)
    except services.NotFound:
        raise HTTPException(404, "not found")
    import json

    return templates.TemplateResponse(request, "object.html", {"e": ent, "raw": json.dumps(ent["object"], indent=2),
                                                               "caller": caller})


@router.get("/feeds", response_class=HTMLResponse)
def feeds(request: Request, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    sources = session.scalars(select(Source).order_by(Source.name)).all()
    return templates.TemplateResponse(request, "feeds.html", {"sources": sources, "caller": caller})


@router.post("/feeds/{source_id}/run")
def run_feed(source_id: int, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    src = session.get(Source, source_id)
    if src is None:
        raise HTTPException(404, "not found")
    jobqueue.enqueue(session, "pull_source", {"source_id": src.id}, priority=10)
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="source.run", detail={"name": src.name}))
    session.commit()
    return RedirectResponse("/ui/feeds", status_code=303)


@router.post("/feeds/{source_id}/toggle")
def toggle_feed(source_id: int, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    src = session.get(Source, source_id)
    if src is None:
        raise HTTPException(404, "not found")
    src.enabled = not src.enabled
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="source.update",
                         detail={"name": src.name, "enabled": src.enabled}))
    session.commit()
    return RedirectResponse("/ui/feeds", status_code=303)


@router.get("/allowlist", response_class=HTMLResponse)
def allowlist(request: Request, error: str | None = None, caller: Caller = Depends(ui_caller),
              session: Session = Depends(get_db)):
    rows = session.scalars(select(AllowlistEntry).order_by(AllowlistEntry.status.desc(), AllowlistEntry.id.desc())).all()
    return templates.TemplateResponse(request, "allowlist.html", {"rows": rows, "error": error, "caller": caller})


@router.post("/allowlist")
def allowlist_add(type: str = Form(...), value: str = Form(...), include_subdomains: bool = Form(False),
                  reason: str = Form(""), caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    try:
        row = add_allowlist_entry(session, type, value, include_subdomains, reason or None, caller.name)
    except ValueError as exc:
        return RedirectResponse(f"/ui/allowlist?error={str(exc)[:100]}", status_code=303)
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="allowlist.add",
                         detail={"type": row.type, "value": row.value}))
    session.commit()
    return RedirectResponse("/ui/allowlist", status_code=303)


@router.post("/allowlist/{entry_id}/approve")
def allowlist_approve(entry_id: int, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    row = session.get(AllowlistEntry, entry_id)
    if row is None:
        raise HTTPException(404, "not found")
    row.status = "active"
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="allowlist.approve",
                         detail={"type": row.type, "value": row.value}))
    session.commit()
    return RedirectResponse("/ui/allowlist", status_code=303)


@router.post("/allowlist/{entry_id}/delete")
def allowlist_delete(entry_id: int, caller: Caller = Depends(ui_caller), session: Session = Depends(get_db)):
    row = session.get(AllowlistEntry, entry_id)
    if row is not None:
        session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="allowlist.delete",
                             detail={"type": row.type, "value": row.value}))
        session.delete(row)
        session.commit()
    return RedirectResponse("/ui/allowlist", status_code=303)
