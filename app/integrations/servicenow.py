"""ServiceNow Table API request planning. Author: Shahryar Jahangir, Aniza Inc."""
import json

import httpx

from .core import Source, identifier

VERSION = "0.2.0"


class ConnectorError(ValueError):
    def __init__(self, code, retryable=False):
        self.code = code
        self.retryable = retryable
        super().__init__(code)


class ServiceNowTableAdapter:
    """Build read requests for a future authorized transport. Never send them here."""

    def read_request(self, source: Source, fields: list[str], *, offset=0, batch_size=100):
        if type(offset) is not int or offset < 0:
            raise ValueError("Offset must be a nonnegative integer")
        if type(batch_size) is not int or not 1 <= batch_size <= 1000:
            raise ValueError("Batch size must be between 1 and 1000")
        selected = {identifier(field) for field in fields} | {"sys_id", "sys_updated_on"}
        query = "ORDERBYsys_id"
        if source.domain is not None:
            selected.add("sys_domain")
            query = "sys_domain=" + source.domain + "^" + query
        return httpx.Request("GET", source.instance + "/api/now/table/" + source.table, params={
            "sysparm_fields": ",".join(sorted(selected)),
            "sysparm_query": query,
            "sysparm_display_value": "false",
            "sysparm_exclude_reference_link": "true",
            "sysparm_limit": str(batch_size),
            "sysparm_offset": str(offset),
        }, headers={"Accept": "application/json"})

    def parse_response(self, response: httpx.Response):
        status = response.status_code
        if status != 200:
            if status == 401:
                raise ConnectorError("authentication_failed")
            if status in (403, 404):
                raise ConnectorError("access_or_availability_unconfirmed")
            if status == 429 or status >= 500:
                raise ConnectorError("provider_temporarily_unavailable", retryable=True)
            raise ConnectorError("provider_request_rejected")
        if len(response.content) > 2_000_000:
            raise ConnectorError("page_byte_budget_exceeded")
        try:
            payload = response.json()
            if not isinstance(payload, dict) or set(payload) != {"result"}:
                raise ValueError
            rows = payload["result"]
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError
            json.dumps(rows, allow_nan=False)
            return rows
        except (ValueError, TypeError):
            raise ConnectorError("invalid_provider_response") from None
