"""Shared pytest fixtures for the bambu_mqtt_proxy tests."""

from __future__ import annotations

import datetime
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPONENT_DIR = REPO_ROOT / "custom_components" / "bambu_mqtt_proxy"

# Import signing.py directly: it only depends on `cryptography`, not on
# Home Assistant, so it can be tested without an HA install.
_spec = importlib.util.spec_from_file_location(
    "signing", COMPONENT_DIR / "signing.py"
)
signing = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("signing", signing)
_spec.loader.exec_module(signing)


@pytest.fixture(scope="session")
def signing_mod():
    """The signing module under test."""
    return signing


@pytest.fixture(scope="session")
def rsa_material():
    """A self-signed RSA cert + matching private key (PEM strings)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(12345)
        .not_valid_before(datetime.datetime(2024, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode()
    )
    return cert_pem, key_pem
