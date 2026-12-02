"""Context-bound protection through existing KMS. Author: Shahryar Jahangir, Aniza Inc."""
import base64
import json

from cryptography.exceptions import InvalidTag
from fastapi import HTTPException

from ..conjur_kms import ConjurError
from ..kms import TransitError, decrypt_evidence, encrypt_evidence, provider
from ..governance_records import evidence_key


class ProtectedDataError(RuntimeError):
    pass


def seal(tenant, identity, purpose, value):
    aad = f"integration:{tenant}:{identity}:{purpose}".encode()
    try:
        key = evidence_key() if provider() == "local" else None
        nonce, ciphertext = encrypt_evidence(json.dumps(value, allow_nan=False).encode(), aad, key)
        return json.dumps({"nonce": base64.b64encode(nonce).decode(),
                           "ciphertext": base64.b64encode(ciphertext).decode()})
    except (TransitError, ConjurError, HTTPException, ValueError, TypeError):
        raise ProtectedDataError("protected_data_unavailable") from None


def unseal(tenant, identity, purpose, blob):
    aad = f"integration:{tenant}:{identity}:{purpose}".encode()
    try:
        value = json.loads(blob)
        nonce = base64.b64decode(value["nonce"], validate=True)
        ciphertext = base64.b64decode(value["ciphertext"], validate=True)
        key = evidence_key() if nonce != b"VAULT1" and not nonce.startswith(b"CJ1") else None
        return json.loads(decrypt_evidence(nonce, ciphertext, aad, key))
    except (TransitError, ConjurError, HTTPException, InvalidTag, ValueError, KeyError, TypeError):
        raise ProtectedDataError("protected_data_unavailable") from None
