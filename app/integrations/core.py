"""Vendor-neutral, stateless mapping preview. Author: Shahryar Jahangir, Aniza Inc."""
import hashlib
import json
import re
from datetime import datetime
from typing import Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,79}", re.ASCII)
SYS_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)


def digest(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()).hexdigest()


def instance_url(value):
    """SaaS origins only in this increment. Validation performs no DNS or HTTP."""
    try:
        url = urlsplit(value)
        host = url.hostname or ""
        valid_host = re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.service-now\.com", host)
        if (url.scheme != "https" or not valid_host or url.port not in (None, 443)
                or url.username is not None or url.password is not None
                or url.path not in ("", "/") or url.query or url.fragment):
            raise ValueError
    except ValueError:
        raise ValueError("Use an HTTPS ServiceNow SaaS instance origin without credentials or a path") from None
    return "https://" + host


def identifier(value):
    if not IDENTIFIER.fullmatch(value):
        raise ValueError("Use a direct table or field identifier")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Source(StrictModel):
    instance: str
    table: str
    domain: str | None = None

    _instance = field_validator("instance")(instance_url)
    _table = field_validator("table")(identifier)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value):
        if value is not None and value != "global" and not SYS_ID.fullmatch(value):
            raise ValueError("Domain must be global or a ServiceNow sys_id")
        return value


class Mapping(StrictModel):
    object_type: Literal["risk", "control", "policy", "requirement", "finding", "task", "evidence"]
    version: int = Field(default=1, ge=1)
    fields: dict[Literal["title", "description", "owner", "reference"], str]

    @field_validator("fields")
    @classmethod
    def valid_fields(cls, value):
        if "title" not in value:
            raise ValueError("Map a source field to title")
        for field in value.values():
            identifier(field)
        return value


class Preview(StrictModel):
    source: Source
    mapping: Mapping
    records: list[dict]

    @model_validator(mode="after")
    def bounded(self):
        try:
            size = len(json.dumps(self.records, ensure_ascii=False, allow_nan=False).encode())
        except (TypeError, ValueError):
            raise ValueError("Records must contain finite JSON values") from None
        if size > 2_000_000:
            raise ValueError("Preview exceeds 2 MB; provide a smaller source export")
        return self


class ConnectorAdapter(Protocol):
    """SDK contract. Implementations construct requests and normalize responses."""
    def read_request(self, source: Source, fields: list[str], *, offset: int = 0,
                     batch_size: int = 100) -> httpx.Request: ...

    def parse_response(self, response: httpx.Response) -> list[dict]: ...


class PreviewError(ValueError):
    pass


def preview_records(value: Preview, tenant_id: str):
    """Validate all rows before returning any candidate. Persist no imported data."""
    UUID(tenant_id)
    candidates = []
    seen = set()
    needed = set(value.mapping.fields.values()) | {"sys_id", "sys_updated_on"}
    if value.source.domain is not None:
        needed.add("sys_domain")
    for index, record in enumerate(value.records, 1):
        identity = record.get("sys_id")
        if not isinstance(identity, str) or not SYS_ID.fullmatch(identity):
            raise PreviewError(f"Row {index} needs a valid sys_id")
        if identity in seen:
            raise PreviewError(f"Row {index} repeats an earlier sys_id")
        seen.add(identity)
        if needed - record.keys():
            raise PreviewError(f"Row {index} is missing requested fields")
        if value.source.domain is not None and record["sys_domain"] != value.source.domain:
            raise PreviewError(f"Row {index} does not match the selected source domain")
        update_marker = record["sys_updated_on"]
        if not isinstance(update_marker, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", update_marker, flags=re.ASCII
        ):
            raise PreviewError(f"Row {index} needs a raw sys_updated_on timestamp")
        try:
            datetime.strptime(update_marker, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            raise PreviewError(f"Row {index} has an invalid update timestamp") from None
        fields = {}
        for destination, origin in value.mapping.fields.items():
            item = record[origin]
            if not isinstance(item, str):
                raise PreviewError(f"Row {index} needs raw string field values")
            fields[destination] = item
        if not fields["title"].strip():
            raise PreviewError(f"Row {index} has an empty title")
        candidates.append({
            "tenant_id": tenant_id,
            "object_type": value.mapping.object_type,
            "fields": fields,
            "source": {
                **value.source.model_dump(), "sys_id": identity,
                "update_marker": update_marker, "mapping_version": value.mapping.version,
                "selected_source_sha256": digest({key: record[key] for key in sorted(needed)}),
            },
        })
    return {
        "provider": "servicenow", "preview_only": True, "created": 0,
        "record_count": len(candidates), "candidates": candidates,
        "source_trust": "operator_supplied_unverified",
        "mapping_sha256": digest(value.mapping.model_dump()),
        "notice": "Preview contains operator-supplied source data. Review source permissions and provenance before import.",
    }
