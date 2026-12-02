"""Typed connection configuration and safe views. Author: Shahryar Jahangir, Aniza Inc."""
import json
from typing import Literal

from pydantic import Field, field_validator, model_validator

from .core import Mapping, Source, StrictModel


class Credential(StrictModel):
    kind: Literal["bearer", "basic"]
    token: str = Field(default="", max_length=16000, repr=False)
    username: str = Field(default="", max_length=300)
    password: str = Field(default="", max_length=16000, repr=False)

    @model_validator(mode="after")
    def valid(self):
        if self.kind == "bearer":
            valid = bool(self.token.strip()) and not self.username and not self.password
        else:
            valid = bool(self.username.strip()) and bool(self.password) and not self.token and ":" not in self.username
        if not valid or any(c in self.token + self.username + self.password for c in "\r\n\x00"):
            raise ValueError("Provide a valid bearer token or service-account username and password")
        return self


class ConnectionConfig(StrictModel):
    name: str = Field(min_length=2, max_length=200)
    environment: Literal["development", "test", "production"] = "test"
    source: Source
    mapping: Mapping
    credentials: Credential | None = Field(default=None, repr=False)
    batch_size: int = Field(default=100, ge=1, le=1000)
    interval_minutes: int = Field(default=0, ge=0, le=10080)
    version: int | None = Field(default=None, ge=1)

    @field_validator("name")
    @classmethod
    def named(cls, value):
        if len(value.strip()) < 2:
            raise ValueError("Enter a connection name")
        return value.strip()


class VersionIn(StrictModel):
    version: int = Field(ge=1)


class ModeIn(VersionIn):
    mode: Literal["disabled", "read_only"]
    confirmed: bool


def view(connection):
    return {
        "id": connection.id, "name": connection.name, "environment": connection.environment,
        "source": json.loads(connection.source_json), "mapping": json.loads(connection.mapping_json),
        "credential_present": bool(connection.credentials), "mode": connection.mode,
        "version": connection.version, "batch_size": connection.batch_size,
        "interval_minutes": connection.interval_minutes, "next_sync_at": connection.next_sync_at,
        "last_success_at": connection.last_success_at, "owner_id": connection.owner_id,
    }


def job_view(job):
    return {name: getattr(job, name) for name in (
        "id", "connection_id", "connection_version", "state", "offset", "processed", "conflicts",
        "attempts", "failures", "last_error", "next_attempt_at", "created_at", "finished_at",
    )}
