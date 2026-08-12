from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .models import Event
from .safety import SafetyError, sign_bytes, validate_controller_url


class TransportError(RuntimeError):
    pass


def post_event(controller: str, secret: str, event: Event, timeout: float = 4.0) -> None:
    base = validate_controller_url(controller)
    payload = event.to_json().encode("utf-8")
    request = Request(
        f"{base}/v1/events",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-GlassBox-Signature": sign_bytes(secret, payload),
            "X-GlassBox-Version": "1",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 202:
                raise TransportError(f"Collector returned HTTP {response.status}")
            json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, SafetyError) as exc:
        raise TransportError(f"Unable to submit signed event: {exc}") from exc

