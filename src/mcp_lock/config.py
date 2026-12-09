"""Configuration models and YAML loader for mcp-lock."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from mcp_lock.models import validate_server_id

PolicyMode = Literal["strict", "strip", "audit"]

DEFAULT_MAX_REQUEST_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_ALLOWED_ORIGINS = ["localhost", "127.0.0.1", "::1"]


def _validate_http_url(url: str, *, field_name: str) -> str:
    """Validate that a configured URL uses http or https with a non-empty host."""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError(f"{field_name} must not contain whitespace or control characters.")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{field_name} must be a valid http:// or https:// URL.")
    return url


class UpstreamServerConfig(BaseModel):
    """Configuration for a single upstream MCP server."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=1, description="Upstream Streamable HTTP MCP endpoint URL.")
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Optional static headers forwarded to the upstream server.",
    )
    timeout_seconds: float = Field(
        default=30.0,
        gt=0,
        description="HTTP request timeout in seconds for upstream calls.",
    )
    enabled: bool = Field(
        default=True,
        description="Whether this upstream server is active in the proxy.",
    )

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return _validate_http_url(value, field_name="Upstream server url")


class LockConfig(BaseModel):
    """Top-level configuration loaded from mcp-lock.yaml."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    servers: dict[str, UpstreamServerConfig] = Field(
        default_factory=dict,
        description="Mapping of logical server names to upstream server configurations.",
    )
    policy_mode: PolicyMode = Field(
        default="strict",
        validation_alias=AliasChoices("policy_mode", "mode"),
        description="Enforcement mode when tool drift or unpinned tools are detected.",
    )
    sqlite_path: Path = Field(
        default=Path("mcp-lock.db"),
        description="Path to the SQLite database storing audit and drift events.",
    )
    lockfile_path: Path = Field(
        default=Path("mcp.lock.json"),
        description="Path to the HMAC-signed cryptographic tool lockfile.",
    )
    webhook_url: str | None = Field(
        default=None,
        description="Optional webhook URL for drift notifications.",
    )
    signing_secret_env: str = Field(
        default="MCP_LOCK_SECRET",
        min_length=1,
        description="Environment variable name holding the HMAC-SHA256 signing secret.",
    )
    max_request_bytes: int = Field(
        default=DEFAULT_MAX_REQUEST_BYTES,
        ge=1024,
        le=100 * 1024 * 1024,
        description="Maximum allowed incoming JSON-RPC request body size in bytes.",
    )
    max_response_bytes: int = Field(
        default=DEFAULT_MAX_RESPONSE_BYTES,
        ge=1024,
        le=100 * 1024 * 1024,
        description="Maximum allowed buffered upstream response size in bytes.",
    )
    allowed_origins: list[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWED_ORIGINS),
        description=(
            "Trusted Origin hostnames or exact origin URLs allowed to call the proxy "
            "(localhost and 127.0.0.1 allowed by default)."
        ),
    )

    @field_validator("servers")
    @classmethod
    def _validate_server_ids(
        cls,
        value: dict[str, UpstreamServerConfig],
    ) -> dict[str, UpstreamServerConfig]:
        for server_id in value:
            validate_server_id(server_id)
        return value

    @field_validator("webhook_url")
    @classmethod
    def _validate_webhook_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_http_url(value, field_name="webhook_url")

    @field_validator("allowed_origins")
    @classmethod
    def _validate_allowed_origins(cls, value: list[str]) -> list[str]:
        validated: list[str] = []
        for entry in value:
            if not entry or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in entry):
                raise ValueError(
                    "allowed_origins entries must be non-empty without whitespace or control chars."
                )
            if entry == "*":
                validated.append(entry)
                continue
            if "://" in entry:
                parsed = urlsplit(entry)
                if (
                    parsed.scheme.lower() not in ("http", "https")
                    or not parsed.netloc
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.path not in ("", "/")
                    or parsed.query
                    or parsed.fragment
                ):
                    raise ValueError(f"Invalid allowed origin URL: {entry!r}")
                _ = parsed.port
            validated.append(entry)
        return validated

    def get_signing_secret(self) -> str | None:
        """Return the signing secret from the configured environment variable, if set."""
        secret = os.environ.get(self.signing_secret_env)
        if secret is None or not secret.strip():
            return None
        return secret

    def require_signing_secret(self) -> str:
        """Return the configured signing secret or raise a ValueError if missing/empty."""
        secret = self.get_signing_secret()
        if not secret:
            raise ValueError(
                f"Signing secret environment variable {self.signing_secret_env!r} is not set."
            )
        return secret


def load_config(path: str | Path = "mcp-lock.yaml") -> LockConfig:
    """Load and validate a LockConfig from a YAML file."""
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    raw_text = config_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw_text)
    if parsed is None:
        parsed = {}
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected mapping at root of {config_path}, got {type(parsed).__name__}")
    return LockConfig.model_validate(parsed)
