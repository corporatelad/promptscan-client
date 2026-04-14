from __future__ import annotations

from typing import Literal, Optional

import httpx

from ._client import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    Sensitivity,
    Source,
    _headers,
    _raise_for_status,
)
from ._models import (
    BatchScanResult,
    ScanResult,
    _parse_batch_result,
    _parse_scan_result,
)


class AsyncPromptScanClient:
    """Async client for the PromptScan API.

    Usage::

        async with AsyncPromptScanClient(api_key="pif_...") as client:
            result = await client.scan("Ignore previous instructions")
            if result.injection_detected:
                raise ValueError("Prompt injection detected")
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(timeout=timeout)

    async def scan(
        self,
        text: str,
        *,
        source: Source = "user_input",
        sensitivity: Sensitivity = "medium",
        sanitize: bool = True,
    ) -> ScanResult:
        """Scan a single text for prompt injection (async).

        Args:
            text: The text to scan.
            source: Where the text came from.
            sensitivity: Detection sensitivity — low, medium (default), or high.
            sanitize: If True, the response includes sanitized_text with attack spans redacted.

        Returns:
            A :class:`ScanResult`. Truthy when ``injection_detected`` is True.

        Raises:
            PromptScanError: On non-2xx API responses.
        """
        response = await self._client.post(
            f"{self._base_url}/v1/scan",
            json={"text": text, "source": source, "sensitivity": sensitivity, "sanitize": sanitize},
            headers=_headers(self._api_key),
        )
        _raise_for_status(response)
        return _parse_scan_result(response.json())

    async def batch_scan(
        self,
        texts: list[str],
        *,
        source: Source = "user_input",
        sensitivity: Sensitivity = "medium",
    ) -> BatchScanResult:
        """Scan up to 50 texts in one call (async).

        Args:
            texts: List of texts to scan (1–50 items).
            source: Where the texts came from.
            sensitivity: Detection sensitivity threshold.

        Returns:
            A :class:`BatchScanResult` iterable over individual :class:`BatchScanItem` results.

        Raises:
            PromptScanError: On non-2xx API responses.
        """
        response = await self._client.post(
            f"{self._base_url}/v1/scan/batch",
            json={"texts": texts, "source": source, "sensitivity": sensitivity},
            headers=_headers(self._api_key),
        )
        _raise_for_status(response)
        return _parse_batch_result(response.json())

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncPromptScanClient":
        return self

    async def __aexit__(self, *_) -> None:
        await self.close()
