from __future__ import annotations

from shadowmcp.judge import _retry_delay


def test_provider_retry_after_and_reset_duration_headers():
    assert _retry_delay("12") == 12
    assert _retry_delay("2m15s") == 135
    assert _retry_delay("500ms") == 1
    assert _retry_delay("not-a-duration") is None
