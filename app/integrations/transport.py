"""Explicit, pinned HTTPS read transport. Author: Shahryar Jahangir, Aniza Inc."""
import base64
import http.client
import ipaddress
import os
import socket
import ssl
import time

import httpx

from .core import instance_url
from .servicenow import ConnectorError

MAX_PAGE_BYTES = 2_000_000


def allowed_origin(origin):
    """Operator policy is an upper bound on tenant activation, including tests."""
    host = httpx.URL(instance_url(origin)).host
    approved = {name.strip().lower() for name in
                os.getenv("LEXIGRID_INTEGRATIONS_ALLOWED_HOSTS", "").split(",") if name.strip()}
    if (os.getenv("LEXIGRID_INTEGRATIONS_NETWORK_ENABLED", "0") != "1"
            or os.getenv("LEXIGRID_INTEGRATIONS_AIRGAPPED", "1") != "0" or host not in approved):
        raise ConnectorError("network_policy_blocked")
    return host


def public_addresses(host):
    try:
        values = sorted({item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    except OSError:
        raise ConnectorError("name_resolution_failed", retryable=True) from None
    if not values:
        raise ConnectorError("name_resolution_failed", retryable=True)
    for value in values:
        address = ipaddress.ip_address(value)
        if not address.is_global or (address.version == 6 and address.ipv4_mapped is not None
                                     and not address.ipv4_mapped.is_global):
            raise ConnectorError("destination_address_blocked")
    return values


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, address):
        super().__init__(hostname, port=443, timeout=12, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def authorization(credentials):
    if credentials["kind"] == "bearer":
        return "Bearer " + credentials["token"]
    raw = (credentials["username"] + ":" + credentials["password"]).encode()
    return "Basic " + base64.b64encode(raw).decode()


def read_page(request, credentials):
    """Only a relative Table API GET, pinned to a validated public SaaS origin."""
    origin = str(request.url.copy_with(path="/", query=None, fragment=None)).rstrip("/")
    host = allowed_origin(origin)
    if (request.method != "GET" or not request.url.path.startswith("/api/now/table/")
            or request.url.host != host):
        raise ConnectorError("unsupported_read_operation")
    address = public_addresses(host)[0]
    connection = PinnedHTTPSConnection(host, address)
    try:
        headers = {"Accept": "application/json", "Accept-Encoding": "identity",
                   "Authorization": authorization(credentials)}
        connection.request("GET", request.url.raw_path.decode("ascii"), headers=headers)
        response = connection.getresponse()
        if response.getheader("Content-Encoding", "identity").lower() not in ("", "identity"):
            raise ConnectorError("unexpected_content_encoding")
        deadline = time.monotonic() + 25
        chunks = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConnectorError("provider_timeout", retryable=True)
            if connection.sock is not None:
                connection.sock.settimeout(min(12, remaining))
            chunk = response.read(min(65536, MAX_PAGE_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_PAGE_BYTES:
                raise ConnectorError("page_byte_budget_exceeded")
        return httpx.Response(response.status, headers=dict(response.getheaders()),
                              content=b"".join(chunks), request=request)
    except ConnectorError:
        raise
    except ssl.SSLError:
        raise ConnectorError("tls_verification_failed") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise ConnectorError("provider_transport_failed", retryable=True) from None
    finally:
        connection.close()
