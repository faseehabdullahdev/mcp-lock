"""HMAC-SHA256 signed lockfile management for mcp.lock.json."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from mcp_lock.canonical import ToolLike, extract_security_snapshot, hash_tool
from mcp_lock.models import LockfileDocument, LockfileEntry

MAX_LOCKFILE_BYTES = 10 * 1024 * 1024


class LockfileTamperError(Exception):
    """Raised when a lockfile is missing a signature, malformed, or fails HMAC verification."""


def _secret_to_bytes(secret: str | bytes) -> bytes:
    """Validate and encode an HMAC signing secret into bytes."""
    if isinstance(secret, str):
        if not secret.strip():
            raise ValueError("Signing secret must not be empty.")
        key = secret.encode("utf-8")
    else:
        key = secret
    if not key:
        raise ValueError("Signing secret must not be empty.")
    return key


def _canonical_lockfile_payload(doc: LockfileDocument) -> bytes:
    """Return deterministic UTF-8 JSON bytes of the lockfile excluding its signature."""
    payload = doc.model_dump(mode="json", exclude={"signature"})
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return serialized.encode("utf-8")


def build_lockfile_entry(
    tool: ToolLike,
    *,
    approved_at: datetime | None = None,
) -> LockfileEntry:
    """Create a LockfileEntry with SHA-256 hash and canonical snapshot for a tool."""
    snapshot = extract_security_snapshot(tool)
    digest = hash_tool(snapshot)
    timestamp = approved_at if approved_at is not None else datetime.now(UTC)
    return LockfileEntry(
        sha256=digest,
        canonical_snapshot=snapshot,
        approved_at=timestamp,
    )


def compute_lockfile_signature(doc: LockfileDocument, secret: str | bytes) -> str:
    """Compute the HMAC-SHA256 hex digest over the canonicalized lockfile payload."""
    key = _secret_to_bytes(secret)
    payload = _canonical_lockfile_payload(doc)
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def sign_lockfile(doc: LockfileDocument, secret: str | bytes) -> LockfileDocument:
    """Return a copy of the lockfile document signed with HMAC-SHA256."""
    signature = compute_lockfile_signature(doc, secret)
    return doc.model_copy(update={"signature": signature})


def verify_lockfile(doc: LockfileDocument, secret: str | bytes) -> None:
    """Verify the lockfile's HMAC-SHA256 signature using constant-time comparison."""
    if not doc.signature:
        raise LockfileTamperError("Lockfile is missing HMAC-SHA256 signature.")

    expected = compute_lockfile_signature(doc, secret)
    if not hmac.compare_digest(expected, doc.signature):
        raise LockfileTamperError("Lockfile HMAC-SHA256 signature verification failed.")


def save_lockfile(
    doc: LockfileDocument,
    path: str | Path = "mcp.lock.json",
    secret: str | bytes | None = None,
) -> LockfileDocument:
    """Optionally sign and atomically write a LockfileDocument to disk as deterministic JSON."""
    to_write = sign_lockfile(doc, secret) if secret is not None else doc
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(
        to_write.model_dump(mode="json"),
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    )
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=target.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"{rendered}\n")
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return to_write


def load_lockfile(
    path: str | Path = "mcp.lock.json",
    secret: str | bytes | None = None,
    *,
    verify: bool = True,
) -> LockfileDocument:
    """Load a LockfileDocument from disk and verify its HMAC-SHA256 signature."""
    source = Path(path)
    if source.exists() and source.is_file() and source.stat().st_size > MAX_LOCKFILE_BYTES:
        raise LockfileTamperError(
            f"Lockfile {source} exceeds maximum allowed size ({MAX_LOCKFILE_BYTES} bytes)."
        )

    try:
        raw_text = source.read_text(encoding="utf-8")
        doc = LockfileDocument.model_validate_json(raw_text)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        if verify:
            raise LockfileTamperError(f"Lockfile structure is invalid or tampered: {exc}") from exc
        raise

    if verify:
        if secret is None:
            raise ValueError("Signing secret is required when verify=True.")
        verify_lockfile(doc, secret)

    return doc
