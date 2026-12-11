"""FastAPI application entry point."""
from __future__ import annotations
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from . import dbtools, models
from .config import settings
from .database import SessionLocal, engine
from .dependencies import require_role
from .routers import agents, alerts, auth, events, files, incidents, jobs, metrics, policies
from .security import audit, hash_password

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("fileguard.backend")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not dbtools.is_at_head(settings.database_url):
        raise RuntimeError("the database is not at the latest migration revision; "
                           "run `python -m app.dbtools status` and then `python -m app.dbtools migrate`")
    with SessionLocal() as db:
        if db.scalar(select(func.count()).select_from(models.User)) == 0:
            if settings.bootstrap_admin_password:
                db.add(models.User(username=settings.bootstrap_admin_user, role="admin",
                                   password_hash=hash_password(settings.bootstrap_admin_password)))
                audit(db, "system", "bootstrap_admin", settings.bootstrap_admin_user)
                db.commit()
                log.info("bootstrap admin created")
            else:
                log.warning("no users exist; set BOOTSTRAP_ADMIN_PASSWORD and restart to create the first admin")
    yield


app = FastAPI(title="FileGuard Backend", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def limit_body(request: Request, call_next):
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > settings.max_body_bytes:
        return JSONResponse({"detail": "payload too large"}, status_code=413)
    return await call_next(request)


for r in (auth, agents, files, events, alerts, incidents, metrics, policies, jobs):
    app.include_router(r.router)


@app.get("/api/health", tags=["system"])
def health():
    """Public liveness probe (used by Docker and the dashboard). Reveals nothing beyond 'ok'."""
    return {"status": "ok"}


@app.get("/api/system/status", tags=["system"])
def system_status(_: models.User = Depends(require_role("viewer"))):
    """Detailed status for signed-in dashboard users only."""
    with SessionLocal() as db:
        db.execute(select(1))
    return {"status": "ok", "database": engine.dialect.name, "version": app.version}
