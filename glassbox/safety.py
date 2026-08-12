from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from .constants import AUTHORIZATION_PHRASE


class SafetyError(ValueError):
    """Raised when a lab safety invariant is not satisfied."""


def _resolved_addresses(hostname: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return {
            ipaddress.ip_address(item[4][0])
            for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        }
    except socket.gaierror as exc:
        raise SafetyError(f"Unable to resolve controller host: {hostname}") from exc


def is_lab_address(value: str) -> bool:
    """True only for loopback, private, or link-local IP space."""
    try:
        addresses = {ipaddress.ip_address(value)}
    except ValueError:
        addresses = _resolved_addresses(value)
    return bool(addresses) and all(
        address.is_private or address.is_loopback or address.is_link_local
        for address in addresses
    )


def validate_controller_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "http":
        raise SafetyError("The lab collector only permits HTTP inside an isolated network.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise SafetyError("Controller URL must contain a host and no embedded credentials.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SafetyError("Controller URL must not contain a path, query, or fragment.")
    if not is_lab_address(parsed.hostname):
        raise SafetyError("Controller must resolve only to private, loopback, or link-local space.")
    return url.rstrip("/")


def validate_authorization(phrase: str) -> None:
    if phrase != AUTHORIZATION_PHRASE:
        raise SafetyError(f"Authorization phrase must exactly match {AUTHORIZATION_PHRASE}.")


def validate_secret(secret: str) -> None:
    if len(secret) < 16:
        raise SafetyError("Shared secret must contain at least 16 characters.")


def sign_bytes(secret: str, payload: bytes) -> str:
    validate_secret(secret)
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_signature(secret: str, payload: bytes, signature: str) -> bool:
    expected = sign_bytes(secret, payload)
    return hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class SafetyStatus:
    authorized: bool
    private_network: bool
    signed_events: bool
    arbitrary_execution: bool = False

    @property
    def safe(self) -> bool:
        return (
            self.authorized
            and self.private_network
            and self.signed_events
            and not self.arbitrary_execution
        )

