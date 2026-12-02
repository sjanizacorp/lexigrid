"""Local integration registry and preview. Author: Shahryar Jahangir, Aniza Inc."""
from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from ..main import User, app, db, log, permit, principal, uid
from .core import Preview, PreviewError, digest, preview_records
from .servicenow import VERSION


# Persistent operations reuse the current tenant-administrator authorization model.
import json
from fastapi import Query
from pydantic import Field
from typing import Literal
from .core import StrictModel
from sqlalchemy import select
from .configuration import ConnectionConfig, ModeIn, VersionIn, job_view, view
from .models import Connection, Job, Mirror, Transaction
from .protection import ProtectedDataError, unseal
from .service import cancel_jobs, enqueue, get_connection, save_connection
from .transport import allowed_origin
from .servicenow import ConnectorError


@app.get("/api/integrations/providers")
def providers(user: User = Depends(principal), session: Session = Depends(db)):
    from sqlalchemy import inspect, select
    configured = []
    if inspect(session.connection()).has_table("integration_connections"):
        configured = session.scalars(select(Connection).where(
            Connection.tenant_id == user.tenant_id, Connection.mode == "read_only")).all()
    network_enabled = False
    for row in configured:
        try:
            allowed_origin(json.loads(row.source_json)["instance"])
            network_enabled = True
        except ConnectorError:
            pass
    return {"providers": [{
        "id": "servicenow", "name": "ServiceNow IRM", "connector_version": VERSION,
        "state": "read_only" if network_enabled else "blocked" if configured else "disabled",
        "capabilities": ["offline_mapping_preview", "read_only_sync", "durable_jobs", "encrypted_source_mirror"],
        "network_enabled": network_enabled, "synchronization_enabled": bool(configured),
        "description": "Review a ServiceNow export locally before configuring synchronization.",
    }]}


@app.post("/api/integrations/servicenow/preview")
def preview(body: Preview, user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    operation = uid()
    try:
        result = preview_records(body, user.tenant_id)
    except PreviewError:
        log(session, user, "integration.preview.rejected", operation, {"provider": "servicenow"})
        session.commit()
        raise HTTPException(422, "Source records failed validation. Check identities, selected fields, timestamps and domain.") from None
    log(session, user, "integration.preview.completed", operation, {
        "provider": "servicenow", "record_count": result["record_count"],
        "mapping_sha256": result["mapping_sha256"], "created": 0,
    })
    session.commit()
    return result




@app.get("/api/integrations/connections")
def connections(user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    rows = session.scalars(select(Connection).where(
        Connection.tenant_id == user.tenant_id).order_by(Connection.created_at, Connection.id)).all()
    return {"items": [view(row) for row in rows]}


@app.post("/api/integrations/connections", status_code=201)
def create_connection(body: ConnectionConfig, user: User = Depends(permit("tenant_admin")),
                      session: Session = Depends(db)):
    try:
        result = save_connection(session, user, body)
    except ProtectedDataError:
        raise HTTPException(503, "Credential protection is unavailable; nothing was saved") from None
    session.commit()
    return result


@app.put("/api/integrations/connections/{identity}")
def edit_connection(identity: str, body: ConnectionConfig, user: User = Depends(permit("tenant_admin")),
                    session: Session = Depends(db)):
    try:
        result = save_connection(session, user, body, identity)
    except ProtectedDataError:
        raise HTTPException(503, "Credential protection is unavailable; nothing was saved") from None
    session.commit()
    return result


@app.post("/api/integrations/connections/{identity}/mode")
def connection_mode(identity: str, body: ModeIn, user: User = Depends(permit("tenant_admin")),
                    session: Session = Depends(db)):
    row = get_connection(session, user.tenant_id, identity, lock=True)
    if body.version != row.version:
        raise HTTPException(409, "Connection changed; refresh before changing mode")
    if not body.confirmed:
        raise HTTPException(422, "Confirm the mode change")
    if body.mode == "read_only":
        try:
            allowed_origin(json.loads(row.source_json)["instance"])
        except ConnectorError:
            raise HTTPException(409, "Deployment egress policy blocks this instance; ask the deployment administrator") from None
    cancel_jobs(session, row)
    row.mode = body.mode
    row.version += 1
    row.owner_id = user.id
    result = view(row)
    log(session, user, "integration.connection.mode", identity,
        {"mode": row.mode, "version": row.version})
    session.commit()
    return result


@app.post("/api/integrations/connections/{identity}/sync", status_code=202)
def queue_sync(identity: str, body: VersionIn, user: User = Depends(permit("tenant_admin")),
               session: Session = Depends(db)):
    row = get_connection(session, user.tenant_id, identity, lock=True)
    if row.version != body.version:
        raise HTTPException(409, "Connection changed; refresh before synchronizing")
    result = job_view(enqueue(session, row, user.id))
    session.commit()
    return result


@app.get("/api/integrations/connections/{identity}/jobs")
def jobs(identity: str, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
         user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    get_connection(session, user.tenant_id, identity)
    rows = session.scalars(select(Job).where(
        Job.tenant_id == user.tenant_id, Job.connection_id == identity
    ).order_by(Job.created_at.desc(), Job.id).limit(limit).offset(offset)).all()
    return {"items": [job_view(row) for row in rows]}


def get_job(session, user, identity):
    job = session.scalar(select(Job).where(Job.id == identity, Job.tenant_id == user.tenant_id))
    if job is None:
        raise HTTPException(404, "Synchronization job not found")
    return job


@app.post("/api/integrations/jobs/{identity}/process")
def process_job(identity: str, user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    get_job(session, user, identity)
    # Release request transaction before the worker claims/commits using its own sessions.
    session.rollback()
    from .. import main
    from .worker import process_one
    return process_one(main.SessionLocal, user.tenant_id, identity)


@app.post("/api/integrations/jobs/{identity}/retry")
def retry_job(identity: str, body: VersionIn, user: User = Depends(permit("tenant_admin")),
              session: Session = Depends(db)):
    job = get_job(session, user, identity)
    row = get_connection(session, user.tenant_id, job.connection_id, lock=True)
    session.refresh(job, with_for_update=True)
    if (row.version != body.version or row.version != job.connection_version
            or row.mode != "read_only" or job.state != "failed"):
        raise HTTPException(409, "Retry requires a failed job with the current enabled configuration")
    if session.scalar(select(Job.id).where(Job.tenant_id == user.tenant_id, Job.active_key == row.id)):
        raise HTTPException(409, "Another synchronization is active")
    from ..main import utc
    job.state = "queued"
    job.active_key = row.id
    job.failures = 0
    job.next_attempt_at = utc()
    log(session, user, "integration.sync.retry_requested", job.id, {"attempts": job.attempts})
    result = job_view(job)
    session.commit()
    return result


@app.get("/api/integrations/jobs/{identity}/transactions")
def transactions(identity: str, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                 user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    get_job(session, user, identity)
    rows = session.scalars(select(Transaction).where(
        Transaction.tenant_id == user.tenant_id, Transaction.job_id == identity
    ).order_by(Transaction.at.desc(), Transaction.id).limit(limit).offset(offset)).all()
    return {"items": [{key: getattr(row, key) for key in
                       ("id", "phase", "offset", "count", "outcome", "at")} for row in rows]}


@app.get("/api/integrations/connections/{identity}/records")
def records(identity: str, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
            user: User = Depends(permit("tenant_admin")), session: Session = Depends(db)):
    get_connection(session, user.tenant_id, identity)
    rows = session.scalars(select(Mirror).where(
        Mirror.tenant_id == user.tenant_id, Mirror.connection_id == identity
    ).order_by(Mirror.external_id).limit(limit).offset(offset)).all()
    try:
        items = [{"id": row.id, "external_id": row.external_id, "state": row.state,
                  "update_marker": row.update_marker, "source_digest": row.source_digest,
                  "conflict_digest": row.conflict_digest,
                  "record": unseal(user.tenant_id, row.id, "record", row.payload),
                  "conflict": unseal(user.tenant_id, row.id, "conflict", row.conflict_payload)
                  if row.conflict_payload else None} for row in rows]
    except ProtectedDataError:
        raise HTTPException(503, "Protected source records are unavailable") from None
    log(session, user, "integration.records.viewed", identity, {"count": len(items)})
    session.commit()
    return {"items": items}


class ResolveIn(StrictModel):
    conflict_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["accept_source", "keep_current"]
    reason: str = Field(min_length=10, max_length=2000)


@app.post("/api/integrations/records/{identity}/resolve")
def resolve_conflict(identity: str, body: ResolveIn, user: User = Depends(permit("tenant_admin")),
                     session: Session = Depends(db)):
    row = session.scalar(select(Mirror).where(
        Mirror.id == identity, Mirror.tenant_id == user.tenant_id).with_for_update())
    if row is None:
        raise HTTPException(404, "Source mirror record not found")
    if row.state != "conflict" or row.conflict_digest != body.conflict_digest:
        raise HTTPException(409, "Conflict changed; refresh before resolving")
    from .protection import seal
    try:
        if body.action == "accept_source":
            candidate = unseal(user.tenant_id, row.id, "conflict", row.conflict_payload)
            row.payload = seal(user.tenant_id, row.id, "record", candidate)
            row.source_digest = row.conflict_digest
            row.update_marker = candidate["source"]["update_marker"]
            row.ignored_digest = None
        else:
            row.ignored_digest = row.conflict_digest
    except ProtectedDataError:
        raise HTTPException(503, "Protected source records are unavailable") from None
    row.state = "observed"
    row.conflict_payload = None
    row.conflict_digest = None
    log(session, user, "integration.conflict.resolved", row.id,
        {"decision": body.action, "reviewed_digest": body.conflict_digest,
         "reason_sha256": digest(body.reason)})
    session.commit()
    return {"id": identity, "state": "observed"}
