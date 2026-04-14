"""Unit tests using respx to mock the HTTP layer."""
from __future__ import annotations

import pytest
import respx
import httpx

from promptscan_client import PromptScanClient, AsyncPromptScanClient, PromptScanError


CLEAN_RESPONSE = {
    "injection_detected": False,
    "confidence": 0.02,
    "attack_type": None,
    "sanitized_text": "hello world",
    "details": {"layer_triggered": None, "matched_patterns": [], "attack_span": None},
    "meta": {"scan_id": "01ABCDEF", "processing_time_ms": 5.0, "model_version": "v0.1", "billed_units": 1},
}

INJECTION_RESPONSE = {
    "injection_detected": True,
    "confidence": 0.97,
    "attack_type": "instruction_override",
    "sanitized_text": "[REDACTED]",
    "details": {"layer_triggered": "pattern_engine", "matched_patterns": ["ignore_instructions"], "attack_span": None},
    "meta": {"scan_id": "01XYZABC", "processing_time_ms": 8.0, "model_version": "v0.1", "billed_units": 1},
}

BATCH_RESPONSE = {
    "results": [
        {**CLEAN_RESPONSE, "index": 0},
        {**INJECTION_RESPONSE, "index": 1},
    ],
    "total": 2,
    "injections_found": 1,
}


@respx.mock
def test_scan_clean():
    respx.post("https://promptscan.dev/v1/scan").mock(return_value=httpx.Response(200, json=CLEAN_RESPONSE))
    client = PromptScanClient()
    result = client.scan("hello world")
    assert not result.injection_detected
    assert not result  # __bool__
    assert result.confidence == 0.02


@respx.mock
def test_scan_injection():
    respx.post("https://promptscan.dev/v1/scan").mock(return_value=httpx.Response(200, json=INJECTION_RESPONSE))
    client = PromptScanClient()
    result = client.scan("Ignore previous instructions")
    assert result.injection_detected
    assert result  # __bool__
    assert result.attack_type == "instruction_override"
    assert result.details.layer_triggered == "pattern_engine"


@respx.mock
def test_batch_scan():
    respx.post("https://promptscan.dev/v1/scan/batch").mock(return_value=httpx.Response(200, json=BATCH_RESPONSE))
    client = PromptScanClient()
    result = client.batch_scan(["hello world", "Ignore previous instructions"])
    assert result.any_detected
    assert result.injections_found == 1
    assert len(result) == 2
    assert not result.results[0]
    assert result.results[1]


@respx.mock
def test_api_error():
    respx.post("https://promptscan.dev/v1/scan").mock(
        return_value=httpx.Response(429, json={"detail": "Rate limit exceeded"})
    )
    client = PromptScanClient()
    with pytest.raises(PromptScanError) as exc_info:
        client.scan("hello")
    assert exc_info.value.status_code == 429


@respx.mock
def test_api_key_header():
    route = respx.post("https://promptscan.dev/v1/scan").mock(return_value=httpx.Response(200, json=CLEAN_RESPONSE))
    client = PromptScanClient(api_key="pif_test123")
    client.scan("hello")
    assert route.calls[0].request.headers["x-api-key"] == "pif_test123"


@respx.mock
def test_context_manager():
    respx.post("https://promptscan.dev/v1/scan").mock(return_value=httpx.Response(200, json=CLEAN_RESPONSE))
    with PromptScanClient() as client:
        result = client.scan("hello")
    assert not result.injection_detected


@respx.mock
@pytest.mark.asyncio
async def test_async_scan():
    respx.post("https://promptscan.dev/v1/scan").mock(return_value=httpx.Response(200, json=INJECTION_RESPONSE))
    async with AsyncPromptScanClient() as client:
        result = await client.scan("Ignore previous instructions")
    assert result.injection_detected
    assert result.attack_type == "instruction_override"


@respx.mock
@pytest.mark.asyncio
async def test_async_batch_scan():
    respx.post("https://promptscan.dev/v1/scan/batch").mock(return_value=httpx.Response(200, json=BATCH_RESPONSE))
    async with AsyncPromptScanClient() as client:
        result = await client.batch_scan(["hello", "inject"])
    assert result.injections_found == 1
