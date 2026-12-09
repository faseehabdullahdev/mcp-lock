"""Non-blocking async webhook alerting for MCP tool drift and policy events."""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

import httpx

from mcp_lock.models import DriftEvent

logger = logging.getLogger(__name__)

_DISCORD_MAX_CONTENT = 1900
_MAX_PENDING_TASKS = 256


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[: limit - 3]}..."


def build_webhook_payload(event: DriftEvent) -> dict[str, Any]:
    """Build a JSON payload compatible with Slack, Discord, and generic webhooks."""
    lines = [
        f"[mcp-lock] Security event `{event.event_type}` on "
        f"`{event.server_name}/{event.tool_name}` (action=`{event.policy_action}`)",
    ]
    if event.expected_sha256:
        lines.append(f"expected: {event.expected_sha256[:12]}...")
    if event.actual_sha256:
        lines.append(f"actual: {event.actual_sha256[:12]}...")
    if event.diff:
        lines.append(f"```diff\n{_truncate(event.diff, 1200)}\n```")

    summary = _truncate("\n".join(lines), _DISCORD_MAX_CONTENT)
    return {
        "text": summary,
        "content": summary,
        "source": "mcp-lock",
        "event": event.model_dump(mode="json"),
    }


async def send_drift_alert(
    webhook_url: str | None,
    event: DriftEvent,
    *,
    timeout_seconds: float = 5.0,
    client: httpx.AsyncClient | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """Send a single drift alert via HTTP POST without raising on failure or timeout."""
    if not webhook_url or not webhook_url.strip():
        return False

    cleaned_url = webhook_url.strip()
    parsed = urlsplit(cleaned_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        logger.warning(
            "Ignoring invalid webhook URL scheme/host for %s/%s",
            event.server_name,
            event.tool_name,
        )
        return False

    payload = build_webhook_payload(event)
    try:
        if client is not None:
            response = await client.post(
                cleaned_url,
                json=payload,
                timeout=timeout_seconds,
            )
        else:
            async with httpx.AsyncClient(
                timeout=timeout_seconds,
                transport=transport,
            ) as temp_client:
                response = await temp_client.post(cleaned_url, json=payload)

        if response.is_error:
            logger.warning(
                "Webhook alert returned HTTP %s for %s/%s",
                response.status_code,
                event.server_name,
                event.tool_name,
            )
            return False
        return True
    except Exception as exc:
        logger.warning(
            "Webhook alert failed for %s/%s: %s",
            event.server_name,
            event.tool_name,
            exc,
        )
        return False


class WebhookAlerter:
    """Manages non-blocking background webhook delivery with graceful draining."""

    def __init__(
        self,
        webhook_url: str | None,
        *,
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.webhook_url = webhook_url.strip() if webhook_url else None
        self.timeout_seconds = timeout_seconds
        self._client = client
        self._transport = transport
        self._pending_tasks: set[asyncio.Task[bool]] = set()

    @property
    def enabled(self) -> bool:
        """Return True when a non-empty webhook URL is configured."""
        return bool(self.webhook_url)

    async def send(self, event: DriftEvent) -> bool:
        """Send a drift alert asynchronously and swallow transport/HTTP errors."""
        return await send_drift_alert(
            self.webhook_url,
            event,
            timeout_seconds=self.timeout_seconds,
            client=self._client,
            transport=self._transport,
        )

    def dispatch(self, event: DriftEvent) -> asyncio.Task[bool] | None:
        """Schedule a drift alert in the background without blocking the proxy hot path."""
        if not self.enabled:
            return None
        if len(self._pending_tasks) >= _MAX_PENDING_TASKS:
            logger.warning(
                "Dropping webhook alert for %s/%s: pending alert queue limit (%d) reached.",
                event.server_name,
                event.tool_name,
                _MAX_PENDING_TASKS,
            )
            return None
        try:
            task = asyncio.create_task(self.send(event))
        except RuntimeError:
            logger.warning("Cannot dispatch webhook alert without a running event loop.")
            return None
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def drain(self) -> None:
        """Wait for all scheduled background webhook alerts to finish."""
        if not self._pending_tasks:
            return
        tasks = list(self._pending_tasks)
        await asyncio.gather(*tasks, return_exceptions=True)
