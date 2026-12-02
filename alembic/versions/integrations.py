"""Tenant-scoped read-only integration connections and recoverable jobs.
Author: Shahryar Jahangir, Aniza Inc.
"""
from alembic import op
import sqlalchemy as sa

revision = "lexigrid_integrations"
down_revision = "lexigrid_schema"
branch_labels = None
depends_on = None

TABLES = ("integration_connections", "integration_jobs", "integration_records", "integration_transactions")


def upgrade():
    op.create_index("uq_users_id_tenant_integrations", "users", ["id", "tenant_id"], unique=True)
    op.create_table(
        "integration_connections",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("environment", sa.String(20), nullable=False),
        sa.Column("source_json", sa.Text, nullable=False),
        sa.Column("mapping_json", sa.Text, nullable=False),
        sa.Column("credentials", sa.Text, nullable=False),
        sa.Column("mode", sa.String(20), nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("batch_size", sa.Integer, nullable=False),
        sa.Column("interval_minutes", sa.Integer, nullable=False),
        sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("id", "tenant_id"),
        sa.ForeignKeyConstraint(["owner_id", "tenant_id"], ["users.id", "users.tenant_id"]),
    )
    op.create_table(
        "integration_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("connection_id", sa.String(36), nullable=False),
        sa.Column("connection_version", sa.Integer, nullable=False),
        sa.Column("requested_by", sa.String(36), nullable=False),
        sa.Column("active_key", sa.String(36)),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("offset", sa.Integer, nullable=False),
        sa.Column("processed", sa.Integer, nullable=False),
        sa.Column("conflicts", sa.Integer, nullable=False),
        sa.Column("expected_total", sa.Integer),
        sa.Column("attempts", sa.Integer, nullable=False),
        sa.Column("failures", sa.Integer, nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_token", sa.String(36)),
        sa.Column("last_error", sa.String(100)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("id", "tenant_id"),
        sa.UniqueConstraint("tenant_id", "active_key"),
        sa.ForeignKeyConstraint(["connection_id", "tenant_id"],
                                ["integration_connections.id", "integration_connections.tenant_id"]),
        sa.ForeignKeyConstraint(["requested_by", "tenant_id"], ["users.id", "users.tenant_id"]),
    )
    op.create_table(
        "integration_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("connection_id", sa.String(36), nullable=False),
        sa.Column("external_id", sa.String(32), nullable=False),
        sa.Column("update_marker", sa.String(19), nullable=False),
        sa.Column("source_digest", sa.String(64), nullable=False),
        sa.Column("payload", sa.Text, nullable=False),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("conflict_digest", sa.String(64)),
        sa.Column("conflict_payload", sa.Text),
        sa.Column("ignored_digest", sa.String(64)),
        sa.Column("config_version", sa.Integer, nullable=False),
        sa.Column("last_job_id", sa.String(36)),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("connection_id", "tenant_id", "external_id"),
        sa.ForeignKeyConstraint(["connection_id", "tenant_id"],
                                ["integration_connections.id", "integration_connections.tenant_id"]),
    )
    op.create_table(
        "integration_transactions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("job_id", sa.String(36), nullable=False),
        sa.Column("phase", sa.String(20), nullable=False),
        sa.Column("offset", sa.Integer, nullable=False),
        sa.Column("count", sa.Integer, nullable=False),
        sa.Column("outcome", sa.String(100), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["job_id", "tenant_id"], ["integration_jobs.id", "integration_jobs.tenant_id"]),
    )
    for table in TABLES:
        op.create_index("ix_" + table + "_tenant_id", table, ["tenant_id"])
    if op.get_bind().dialect.name == "postgresql":
        for table in TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"""
                CREATE POLICY {table}_tenant ON {table}
                USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
                WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
            """)
            op.execute(f"REVOKE ALL ON {table} FROM lexigrid_runtime")
            grants = "SELECT, INSERT" if table == "integration_transactions" else "SELECT, INSERT, UPDATE"
            op.execute(f"GRANT {grants} ON {table} TO lexigrid_runtime")


def downgrade():
    raise RuntimeError("Preserve connection and synchronization history; disable the connector for rollback")
