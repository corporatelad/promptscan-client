from __future__ import annotations

from typing import Literal, Optional

import httpx

from ._models import (
    BatchScanResult,
    ScanResult,
    _parse_batch_result,
    _parse_scan_result,
)

DEFAULT_BASE_URL = "https://promptscan.dev"
DEFAULT_TIMEOUT = 10.0

Sensitivity = Literal["low", "medium", "high"]
Source = Literal["user_input", "web_page", "email", "pdf", "api_response"]


class PromptScanError(Exception):
    """Raised when the API returns an error response."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(f"HTTP {status_code}: {message}")


def _headers(api_key: Optional[str]) -> dict[str, str]:
    h = {"Content-Type": "application/json"}
    if api_key:
        h["X-API-Key"] = api_key
    return h


def _raise_for_status(response: httpx.Response) -> None:
    if response.is_error:
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        raise PromptScanError(response.status_code, detail)


class PromptScanClient:
    """Synchronous client for the PromptScan API.

    Usage::

        client = PromptScanClient(api_key="pif_...")
        result = client.scan("Ignore previous instructions")
        if result.injection_detected:
            raise ValueError("Prompt injection detected")

    Use as a context manager to ensure the underlying HTTP connection is closed::

        with PromptScanClient(api_key="pif_...") as client:
            result = client.scan(user_input)
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(timeout=timeout)

    def scan(
        self,
        text: str,
        *,
        source: Source = "user_input",
        sensitivity: Sensitivity = "medium",
        sanitize: bool = True,
    ) -> ScanResult:
        """Scan a single text for prompt injection.

        Args:
            text: The text to scan.
            source: Where the text came from (user_input, web_page, email, pdf, api_response).
            sensitivity: Detection sensitivity — low, medium (default), or high.
            sanitize: If True, the response includes sanitized_text with attack spans redacted.

        Returns:
            A :class:`ScanResult`. Truthy when ``injection_detected`` is True.

        Raises:
            PromptScanError: On non-2xx API responses.
        """
        response = self._client.post(
            f"{self._base_url}/v1/scan",
            json={"text": text, "source": source, "sensitivity": sensitivity, "sanitize": sanitize},
            headers=_headers(self._api_key),
        )
        _raise_for_status(response)
        return _parse_scan_result(response.json())

    def batch_scan(
        self,
        texts: list[str],
        *,
        source: Source = "user_input",
        sensitivity: Sensitivity = "medium",
    ) -> BatchScanResult:
        """Scan up to 50 texts in one call.

        Args:
            texts: List of texts to scan (1–50 items).
            source: Where the texts came from.
            sensitivity: Detection sensitivity threshold.

        Returns:
            A :class:`BatchScanResult` iterable over individual :class:`BatchScanItem` results.

        Raises:
            PromptScanError: On non-2xx API responses.
        """
        response = self._client.post(
            f"{self._base_url}/v1/scan/batch",
            json={"texts": texts, "source": source, "sensitivity": sensitivity},
            headers=_headers(self._api_key),
        )
        _raise_for_status(response)
        return _parse_batch_result(response.json())

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> "PromptScanClient":
        return self

    def __exit__(self, *_) -> None:
        self.close()
