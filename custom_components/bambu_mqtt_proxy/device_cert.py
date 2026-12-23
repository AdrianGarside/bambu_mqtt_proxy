"""Capture the printer's device certificate from app_cert_install reports.

The proxy injects an app_cert_install command on get_version requests; the
printer answers with its certificate in the report's "printer_cert" field.
That certificate's public key encrypts command arguments (param/url ->
*_enc), so the proxy must keep it current. This module extracts and parses
the certificate from those reports.

Validation of the certificate chain (trust roots, serial identity, leaf
constraints, key usage) is the consumer integration's job (see
ha-bambulab's _handle_security_report_locked); the proxy only captures.
"""

from __future__ import annotations

import logging
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

LOGGER = logging.getLogger(__name__)

# Printer certificates are small; refuse anything larger to bound parsing.
_MAX_PRINTER_CERT_LEN = 64 * 1024


def extract_device_cert_pem(payload: Any) -> str | None:
    """Return the printer_cert PEM from an app_cert_install report, if any.

    Recognizes {"print": {"command": "app_cert_install", "printer_cert": ...}}
    and a top-level {"security": {...}} variant. Returns None when the
    payload is not such a report or carries no usable certificate.
    """
    if not isinstance(payload, dict):
        return None
    section = payload.get("print")
    if not isinstance(section, dict) or section.get("command") != "app_cert_install":
        section = payload.get("security")
        if not isinstance(section, dict) or section.get("command") != "app_cert_install":
            return None
    printer_cert = section.get("printer_cert")
    if not isinstance(printer_cert, str) or not printer_cert:
        return None
    if len(printer_cert) > _MAX_PRINTER_CERT_LEN:
        LOGGER.error("app_cert_install report printer_cert too large; ignoring")
        return None
    return printer_cert


def device_public_key_from_pem(pem: str) -> RSAPublicKey:
    """Parse a printer certificate PEM and return its RSA public key.

    Raises ValueError on any parsing or key-type failure.
    """
    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"printer cert public key is not RSA: {type(key)}")
    return key
