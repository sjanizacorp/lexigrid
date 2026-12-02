"""Durable connector state. Author: Shahryar Jahangir, Aniza Inc."""
from sqlalchemy import Column, DateTime, ForeignKey, ForeignKeyConstraint, Integer, String, Text, UniqueConstraint

from ..main import Base, uid, utc


class Connection(Base):
    __tablename__ = "integration_connections"
    id = Column(String(36), primary_key=True, default=uid)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    owner_id = Column(String(36), nullable=False)
    environment = Column(String(20), nullable=False)
    source_json = Column(Text, nullable=False)
    mapping_json = Column(Text, nullable=False)
    credentials = Column(Text, nullable=False)
    mode = Column(String(20), nullable=False, default="disabled")
    version = Column(Integer, nullable=False, default=1)
    batch_size = Column(Integer, nullable=False, default=100)
    interval_minutes = Column(Integer, nullable=False, default=0)
    next_sync_at = Column(DateTime(timezone=True), nullable=False, default=utc)
    last_success_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc)
    __mapper_args__ = {"version_id_col": version, "version_id_generator": False}
    __table_args__ = (
        UniqueConstraint("id", "tenant_id"),
        ForeignKeyConstraint(["owner_id", "tenant_id"], ["users.id", "users.tenant_id"]),
    )


class Job(Base):
    __tablename__ = "integration_jobs"
    id = Column(String(36), primary_key=True, default=uid)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    connection_id = Column(String(36), nullable=False)
    connection_version = Column(Integer, nullable=False)
    requested_by = Column(String(36), nullable=False)
    active_key = Column(String(36))
    state = Column(String(20), nullable=False, default="queued")
    offset = Column(Integer, nullable=False, default=0)
    processed = Column(Integer, nullable=False, default=0)
    conflicts = Column(Integer, nullable=False, default=0)
    expected_total = Column(Integer)
    attempts = Column(Integer, nullable=False, default=0)
    failures = Column(Integer, nullable=False, default=0)
    next_attempt_at = Column(DateTime(timezone=True), nullable=False, default=utc)
    lease_token = Column(String(36))
    last_error = Column(String(100))
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc)
    finished_at = Column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("id", "tenant_id"),
        UniqueConstraint("tenant_id", "active_key"),
        ForeignKeyConstraint(["connection_id", "tenant_id"],
                             ["integration_connections.id", "integration_connections.tenant_id"]),
        ForeignKeyConstraint(["requested_by", "tenant_id"], ["users.id", "users.tenant_id"]),
    )


class Mirror(Base):
    __tablename__ = "integration_records"
    id = Column(String(36), primary_key=True, default=uid)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    connection_id = Column(String(36), nullable=False)
    external_id = Column(String(32), nullable=False)
    update_marker = Column(String(19), nullable=False)
    source_digest = Column(String(64), nullable=False)
    payload = Column(Text, nullable=False)
    state = Column(String(20), nullable=False, default="observed")
    conflict_digest = Column(String(64))
    conflict_payload = Column(Text)
    ignored_digest = Column(String(64))
    config_version = Column(Integer, nullable=False, default=1)
    last_job_id = Column(String(36))
    observed_at = Column(DateTime(timezone=True), nullable=False, default=utc)
    __table_args__ = (
        UniqueConstraint("connection_id", "tenant_id", "external_id"),
        ForeignKeyConstraint(["connection_id", "tenant_id"],
                             ["integration_connections.id", "integration_connections.tenant_id"]),
    )


class Transaction(Base):
    __tablename__ = "integration_transactions"
    id = Column(String(36), primary_key=True, default=uid)
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    job_id = Column(String(36), nullable=False)
    phase = Column(String(20), nullable=False)
    offset = Column(Integer, nullable=False)
    count = Column(Integer, nullable=False, default=0)
    outcome = Column(String(100), nullable=False)
    at = Column(DateTime(timezone=True), nullable=False, default=utc)
    __table_args__ = (
        ForeignKeyConstraint(["job_id", "tenant_id"], ["integration_jobs.id", "integration_jobs.tenant_id"]),
    )
