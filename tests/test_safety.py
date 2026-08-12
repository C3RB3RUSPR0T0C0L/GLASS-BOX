import unittest
from unittest.mock import patch

from glassbox.constants import AUTHORIZATION_PHRASE
from glassbox.safety import (
    SafetyError,
    is_lab_address,
    sign_bytes,
    validate_authorization,
    validate_controller_url,
    validate_secret,
    verify_signature,
)


class SafetyTests(unittest.TestCase):
    def test_private_ranges_are_allowed(self):
        for address in ("127.0.0.1", "10.4.2.1", "172.16.9.4", "192.168.56.10", "169.254.1.2", "::1"):
            with self.subTest(address=address):
                self.assertTrue(is_lab_address(address))

    def test_public_ranges_are_blocked(self):
        self.assertFalse(is_lab_address("8.8.8.8"))
        with self.assertRaises(SafetyError):
            validate_controller_url("http://8.8.8.8:8765")

    def test_controller_rejects_https_and_paths(self):
        with self.assertRaises(SafetyError):
            validate_controller_url("https://127.0.0.1:8765")
        with self.assertRaises(SafetyError):
            validate_controller_url("http://127.0.0.1:8765/anything")

    def test_authorization_is_exact(self):
        validate_authorization(AUTHORIZATION_PHRASE)
        with self.assertRaises(SafetyError):
            validate_authorization("yes")

    def test_hmac_signature(self):
        secret = "student-lab-secret"
        payload = b'{"program":"glassbox"}'
        signature = sign_bytes(secret, payload)
        self.assertTrue(verify_signature(secret, payload, signature))
        self.assertFalse(verify_signature(secret, payload + b"x", signature))
        with self.assertRaises(SafetyError):
            validate_secret("short")


if __name__ == "__main__":
    unittest.main()

