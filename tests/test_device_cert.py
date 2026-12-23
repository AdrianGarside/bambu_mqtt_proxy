"""Tests for capturing the printer device cert from app_cert_install reports."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPONENT_DIR = REPO_ROOT / "custom_components" / "bambu_mqtt_proxy"


@pytest.fixture(scope="session")
def device_cert_mod():
    """The device_cert module under test."""
    spec = importlib.util.spec_from_file_location(
        "bambu_proxy_device_cert", COMPONENT_DIR / "device_cert.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("bambu_proxy_device_cert", mod)
    spec.loader.exec_module(mod)
    return mod


class TestExtractDeviceCertPem:
    def test_print_report_extracts(self, device_cert_mod):
        payload = {
            "print": {
                "command": "app_cert_install",
                "result": "success",
                "printer_cert": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
            }
        }
        assert device_cert_mod.extract_device_cert_pem(payload) == payload["print"]["printer_cert"]

    def test_security_report_extracts(self, device_cert_mod):
        payload = {
            "security": {
                "command": "app_cert_install",
                "printer_cert": "PEM",
            }
        }
        assert device_cert_mod.extract_device_cert_pem(payload) == "PEM"

    def test_other_command_ignored(self, device_cert_mod):
        assert device_cert_mod.extract_device_cert_pem(
            {"print": {"command": "set_fan", "printer_cert": "PEM"}}
        ) is None

    def test_no_printer_cert_returns_none(self, device_cert_mod):
        assert device_cert_mod.extract_device_cert_pem(
            {"print": {"command": "app_cert_install", "result": "failed"}}
        ) is None

    def test_non_string_cert_rejected(self, device_cert_mod):
        assert device_cert_mod.extract_device_cert_pem(
            {"print": {"command": "app_cert_install", "printer_cert": 42}}
        ) is None

    def test_oversized_cert_rejected(self, device_cert_mod, caplog):
        payload = {
            "print": {
                "command": "app_cert_install",
                "printer_cert": "x" * (64 * 1024 + 1),
            }
        }
        with caplog.at_level("ERROR"):
            assert device_cert_mod.extract_device_cert_pem(payload) is None

    def test_non_dict_ignored(self, device_cert_mod):
        assert device_cert_mod.extract_device_cert_pem("junk") is None


class TestDevicePublicKeyFromPem:
    def test_parses_rsa_cert(self, device_cert_mod, rsa_material):
        cert_pem, _ = rsa_material
        key = device_cert_mod.device_public_key_from_pem(cert_pem)
        assert key.key_size == 2048

    def test_invalid_pem_raises(self, device_cert_mod):
        with pytest.raises(ValueError):
            device_cert_mod.device_public_key_from_pem("not a cert")
