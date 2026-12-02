"""Leased, fenced read-only synchronization. Author: Shahryar Jahangir, Aniza Inc."""
import argparse
import json
import time
from datetime import timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import or_, select, text, update

from ..main import Tenant, User, log, uid, utc
from .configuration import job_view
from .core import Mapping, Preview, PreviewError, Source, preview_records
from .models import Connection, Job, Mirror, Transaction
from .protection import ProtectedDataError, seal, unseal
from .service import enqueue
from .servicenow import ConnectorError, ServiceNowTableAdapter
from .transport import allowed_origin, read_page

LEASE_SECONDS = 300
MAX_FAILURES = 5


def scope(session, tenant):
    if session.bind.dialect.name == "postgresql":
        session.execute(text("SELECT set_config('app.tenant_id', :tenant, true)"), {"tenant": tenant})


def actor(tenant):
    return SimpleNamespace(id="system:integration-worker", tenant_id=tenant)


def claim(session, tenant, identity=None):
    now = utc()
    query = select(Job).where(
        Job.tenant_id == tenant, Job.active_key.is_not(None),
        Job.state.in_(("queued", "retry", "running")), Job.next_attempt_at <= now,
    ).order_by(Job.created_at, Job.id).with_for_update(skip_locked=True)
    if identity:
        query = query.where(Job.id == identity)
    job = session.scalar(query.limit(1))
    if job is None:
        return None
    token = uid()
    # Compare eligibility again for SQLite/concurrent claims.
    changed = session.execute(update(Job).where(
        Job.id == job.id, Job.tenant_id == tenant, Job.next_attempt_at <= now,
        Job.active_key.is_not(None), Job.state.in_(("queued", "retry", "running")),
    ).values(state="running", lease_token=token, attempts=Job.attempts + 1,
             next_attempt_at=now + timedelta(seconds=LEASE_SECONDS))
      .execution_options(synchronize_session=False).returning(Job.id)).scalar_one_or_none()
    if changed is None:
        return None
    session.refresh(job)
    connection = session.scalar(select(Connection).where(
        Connection.id == job.connection_id, Connection.tenant_id == tenant))
    owner = session.scalar(select(User).where(
        User.id == connection.owner_id, User.tenant_id == tenant, User.active == 1))
    if (connection.mode != "read_only" or connection.version != job.connection_version
            or owner is None or owner.role not in ("tenant_admin", "platform_admin")):
        job.state = "cancelled"
        job.active_key = None
        job.lease_token = None
        job.finished_at = now
        job.last_error = "configuration_or_authorization_changed"
        log(session, actor(tenant), "integration.sync.cancelled", job.id, {"reason": job.last_error})
        return None
    snapshot = {
        "job_id": job.id, "tenant_id": tenant, "token": token, "offset": job.offset,
        "connection_id": connection.id, "connection_version": connection.version,
        "source": json.loads(connection.source_json), "mapping": json.loads(connection.mapping_json),
        "batch_size": connection.batch_size, "credentials": connection.credentials,
    }
    session.add(Transaction(tenant_id=tenant, job_id=job.id, phase="claim",
                            offset=job.offset, outcome="page_claimed"))
    return snapshot


def fetch(snapshot):
    source = Source.model_validate(snapshot["source"])
    allowed_origin(source.instance)
    mapping = Mapping.model_validate(snapshot["mapping"])
    credentials = unseal(snapshot["tenant_id"], snapshot["connection_id"], "credentials", snapshot["credentials"])
    adapter = ServiceNowTableAdapter()
    request = adapter.read_request(source, list(mapping.fields.values()),
                                   offset=snapshot["offset"], batch_size=snapshot["batch_size"])
    response = read_page(request, credentials)
    records = adapter.parse_response(response)
    count = response.headers.get("X-Total-Count", "")
    if not count.isascii() or not count.isdecimal() or len(count) > 12:
        raise ConnectorError("pagination_count_unconfirmed")
    count = int(count)
    if len(records) > snapshot["batch_size"] or count < snapshot["offset"] + len(records):
        raise ConnectorError("invalid_pagination_result")
    preview = preview_records(Preview(source=source, mapping=mapping, records=records), snapshot["tenant_id"])
    return preview["candidates"], count


def store_page(session, connection, job, candidates):
    for candidate in candidates:
        src = candidate["source"]
        row = session.scalar(select(Mirror).where(
            Mirror.tenant_id == job.tenant_id, Mirror.connection_id == connection.id,
            Mirror.external_id == src["sys_id"]))
        if row is not None and row.last_job_id == job.id:
            raise ConnectorError("repeated_source_identity")
        if row is None:
            row = Mirror(id=uid(), tenant_id=job.tenant_id, connection_id=connection.id,
                         external_id=src["sys_id"], config_version=connection.version,
                         update_marker=src["update_marker"], source_digest=src["selected_source_sha256"])
            row.payload = seal(job.tenant_id, row.id, "record", candidate)
            session.add(row)
        elif src["update_marker"] < row.update_marker:
            # Preserve the newer existing observation.
            pass
        elif (src["update_marker"] == row.update_marker
              and src["selected_source_sha256"] != row.source_digest
              and connection.version == row.config_version):
            if row.ignored_digest != src["selected_source_sha256"]:
                row.state = "conflict"
                row.conflict_digest = src["selected_source_sha256"]
                row.conflict_payload = seal(job.tenant_id, row.id, "conflict", candidate)
                job.conflicts += 1
        else:
            row.payload = seal(job.tenant_id, row.id, "record", candidate)
            row.source_digest = src["selected_source_sha256"]
            row.update_marker = src["update_marker"]
            row.config_version = connection.version
            row.state = "observed"
            row.conflict_digest = None
            row.conflict_payload = None
            row.ignored_digest = None
        row.last_job_id = job.id
        row.observed_at = utc()


def finish(session, snapshot, result=None, error=None):
    tenant = snapshot["tenant_id"]
    # Match the API's connection-then-job lock order.
    connection = session.scalar(select(Connection).where(
        Connection.id == snapshot["connection_id"], Connection.tenant_id == tenant).with_for_update())
    job = session.scalar(select(Job).where(Job.id == snapshot["job_id"], Job.tenant_id == tenant)
                         .with_for_update().execution_options(populate_existing=True))
    if job.lease_token != snapshot["token"] or job.state != "running":
        return {"state": "superseded"}
    if (connection.mode != "read_only" or connection.version != snapshot["connection_version"]
            or job.next_attempt_at.replace(tzinfo=job.next_attempt_at.tzinfo or timezone.utc) <= utc()):
        job.state = "cancelled"
        job.active_key = None
        job.lease_token = None
        job.finished_at = utc()
        log(session, actor(tenant), "integration.sync.cancelled", job.id, {"reason": "configuration_or_lease_changed"})
        return job_view(job)
    if error is not None:
        job.failures += 1
        job.last_error = error.code
        job.state = "retry" if error.retryable and job.failures < MAX_FAILURES else "failed"
        job.next_attempt_at = utc() + timedelta(seconds=min(3600, 30 * 2 ** job.failures))
        if job.state == "failed":
            job.active_key = None
            job.finished_at = utc()
        outcome = error.code
        processed = 0
    else:
        candidates, total = result
        if job.expected_total is not None and job.expected_total != total:
            raise ConnectorError("source_collection_changed")
        job.expected_total = total
        store_page(session, connection, job, candidates)
        processed = len(candidates)
        job.processed += processed
        job.offset += connection.batch_size
        job.failures = 0
        job.last_error = None
        job.state = "queued" if job.offset < total else "succeeded"
        job.next_attempt_at = utc()
        if job.state == "succeeded":
            job.active_key = None
            job.finished_at = utc()
            connection.last_success_at = utc()
        outcome = "page_committed"
    job.lease_token = None
    session.add(Transaction(tenant_id=tenant, job_id=job.id, phase="result",
                            offset=snapshot["offset"], count=processed, outcome=outcome))
    session.flush()
    response = job_view(job)
    log(session, actor(tenant), "integration.sync.page", job.id,
        {"state": job.state, "count": processed, "offset": snapshot["offset"], "outcome": outcome})
    return response


def process_one(session_factory, tenant, identity=None):
    with session_factory() as session:
        scope(session, tenant)
        snapshot = claim(session, tenant, identity)
        session.commit()
    if snapshot is None:
        return {"state": "not_due"}
    error = None
    result = None
    try:
        result = fetch(snapshot)
    except ConnectorError as exc:
        error = exc
    except ProtectedDataError:
        error = ConnectorError("protected_data_unavailable", retryable=True)
    except (PreviewError, ValueError, TypeError, KeyError):
        error = ConnectorError("invalid_source_records")
    with session_factory() as session:
        scope(session, tenant)
        try:
            outcome = finish(session, snapshot, result, error)
            session.commit()
            return outcome
        except (ConnectorError, ProtectedDataError) as exc:
            session.rollback()
            scope(session, tenant)
            failure = exc if isinstance(exc, ConnectorError) else ConnectorError("protected_data_unavailable", retryable=True)
            outcome = finish(session, snapshot, error=failure)
            session.commit()
            return outcome


def scan_all(session_factory=None):
    if session_factory is None:
        from .. import main
        session_factory = main.SessionLocal
    with session_factory() as session:
        tenants = session.scalars(select(Tenant.id).order_by(Tenant.id)).all()
    outcomes = []
    for tenant in tenants:
        with session_factory() as session:
            scope(session, tenant)
            rows = session.scalars(select(Connection).where(
                Connection.tenant_id == tenant, Connection.mode == "read_only",
                Connection.interval_minutes > 0, Connection.next_sync_at <= utc(),
            ).with_for_update(skip_locked=True)).all()
            for row in rows:
                enqueue(session, row, row.owner_id)
            session.commit()
        outcomes.append(process_one(session_factory, tenant))
    return outcomes


def main():
    parser = argparse.ArgumentParser(description="Read-only integration page worker")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval-seconds", type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.interval_seconds <= 3600:
        parser.error("Worker interval must be between 1 and 3600 seconds")
    while True:
        scan_all()
        if args.once:
            return
        time.sleep(args.interval_seconds)


if __name__ == "__main__":
    main()
