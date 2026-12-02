"""Tenant-scoped durable synchronization operations. Author: Shahryar Jahangir, Aniza Inc."""
import json
from datetime import timedelta
from types import SimpleNamespace

from fastapi import HTTPException
from sqlalchemy import select, update

from ..main import log, uid, utc
from .configuration import view
from .models import Connection, Job
from .protection import seal


def get_connection(session, tenant, identity, *, lock=False):
    query = select(Connection).where(Connection.id == identity, Connection.tenant_id == tenant)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = session.scalar(query)
    if row is None:
        raise HTTPException(404, "Integration connection not found")
    return row


def cancel_jobs(session, row):
    session.execute(update(Job).where(
        Job.tenant_id == row.tenant_id, Job.connection_id == row.id, Job.active_key.is_not(None),
    ).values(state="cancelled", active_key=None, lease_token=None, finished_at=utc(),
             last_error="configuration_changed"))


def save_connection(session, user, body, identity=None):
    if identity:
        row = get_connection(session, user.tenant_id, identity, lock=True)
        if body.version != row.version:
            raise HTTPException(409, "Connection changed; refresh before saving")
        if json.loads(row.source_json) != body.source.model_dump() or (
                json.loads(row.mapping_json)["object_type"] != body.mapping.object_type):
            raise HTTPException(422, "Create a new connection to change source identity or record type")
        cancel_jobs(session, row)
        row.version += 1
    else:
        if body.credentials is None or body.version is not None:
            raise HTTPException(422, "New connections require credentials and no existing version")
        row = Connection(id=uid(), tenant_id=user.tenant_id, version=1)
        session.add(row)
    row.name = body.name
    row.environment = body.environment
    row.source_json = json.dumps(body.source.model_dump())
    mapping = body.mapping.model_dump()
    mapping["version"] = row.version
    row.mapping_json = json.dumps(mapping)
    if body.credentials is not None:
        row.credentials = seal(row.tenant_id, row.id, "credentials", body.credentials.model_dump())
    row.owner_id = user.id
    row.mode = "disabled"
    row.batch_size = body.batch_size
    row.interval_minutes = body.interval_minutes
    row.next_sync_at = utc()
    session.flush()
    result = view(row)
    log(session, user, "integration.connection.saved", row.id,
        {"version": row.version, "mode": row.mode, "credential_replaced": body.credentials is not None})
    return result


def enqueue(session, connection, requested_by):
    active = session.scalar(select(Job).where(
        Job.tenant_id == connection.tenant_id, Job.active_key == connection.id))
    if active is not None:
        return active
    if connection.mode != "read_only":
        raise HTTPException(409, "Enable read-only mode before synchronizing")
    job = Job(id=uid(), tenant_id=connection.tenant_id, connection_id=connection.id,
              connection_version=connection.version, requested_by=requested_by,
              active_key=connection.id, state="queued")
    session.add(job)
    connection.next_sync_at = utc() + timedelta(minutes=max(connection.interval_minutes, 1))
    session.flush()
    actor = SimpleNamespace(id=requested_by, tenant_id=connection.tenant_id)
    log(session, actor, "integration.sync.queued", job.id,
        {"connection_id": connection.id, "version": connection.version})
    return job
