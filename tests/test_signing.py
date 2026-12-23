"""Tests for the payload rewriting and signing logic in signing.py."""

from __future__ import annotations

import base64
import datetime
import json

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


# ---------------------------------------------------------------------------
# Flag clearing
# ---------------------------------------------------------------------------


class TestClearSignatureRequiredFlags:
    def test_fun_bit_cleared(self, signing_mod):
        # Matches ha-bambulab test vectors: dev mode bit 0x20000000.
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "3EC1AFFF9CFF"}}
        )
        assert int(out["print"]["fun"], 16) == 0x3EC18FFF9CFF

    def test_fun_without_bit_unchanged(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "10000000"}}
        )
        assert out["print"]["fun"] == "10000000"

    def test_fun_invalid_hex_tolerated(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "zz"}}
        )
        assert out["print"]["fun"] == "zz"

    def test_empty_fun_tolerated(self, signing_mod):
        out = signing_mod._clear_signature_required_flags({"print": {"fun": ""}})
        assert out["print"]["fun"] == ""

    def test_flag3_bit_cleared(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"flag3": 0x10 | 0x10000}}
        )
        # Only AUTHORIZATION_CONTROL_ENABLED (0x10) is cleared; SUPPORTED
        # (0x10000) remains.
        assert out["print"]["flag3"] == 0x10000

    def test_both_bits_cleared(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "20000000", "flag3": 0x10}}
        )
        assert int(out["print"]["fun"], 16) == 0
        assert out["print"]["flag3"] == 0

    def test_payload_without_print_unchanged(self, signing_mod):
        payload = {"info": {"sequence_id": "0", "command": "get_version"}}
        out = signing_mod._clear_signature_required_flags(payload)
        assert out == payload

    def test_original_not_mutated(self, signing_mod):
        payload = {"print": {"fun": "20000000"}}
        signing_mod._clear_signature_required_flags(payload)
        assert payload["print"]["fun"] == "20000000"


# ---------------------------------------------------------------------------
# Command detection
# ---------------------------------------------------------------------------


class TestHasCommands:
    def test_command_present(self, signing_mod):
        assert signing_mod._has_commands({"print": {"command": "fan_speed_set"}})

    def test_status_push_without_command(self, signing_mod):
        assert not signing_mod._has_commands({"print": {"state": "RUNNING"}})

    def test_empty_command_is_falsy(self, signing_mod):
        assert not signing_mod._has_commands({"print": {"command": ""}})

    def test_non_dict(self, signing_mod):
        assert not signing_mod._has_commands("junk")


# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------


class TestPemHelpers:
    def test_leaf_pem_from_single_cert(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        leaf = signing_mod.leaf_pem_from_chain(cert_pem)
        assert leaf.startswith("-----BEGIN CERTIFICATE-----")
        assert leaf.endswith("-----\n") or leaf.endswith("-----")

    def test_leaf_pem_rejects_garbage(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.leaf_pem_from_chain("not a cert")

    def test_leaf_pem_rejects_empty(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.leaf_pem_from_chain("")

    def test_cert_id_format(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        # lowercase hex serial ("3039" for 12345) + RFC4514 issuer.
        assert cert_id.startswith("3039")
        assert "CN=test" in cert_id

    def test_cert_id_serial_padded_to_even_hex(self, signing_mod):
        # Reference impl left-pads odd-length serial hex with "0"
        # (e.g. serial 0xFF -> "0ff", not "ff").
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(0xFFF)
            .not_valid_before(datetime.datetime(2024, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1))
            .sign(key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        assert cert_id.startswith("0fffCN=test")

    def test_load_signing_key_rejects_garbage(self, signing_mod):
        with pytest.raises(Exception):
            signing_mod.load_signing_key("not a key")


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


class TestMaybeSign:
    def test_print_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        out = signing_mod.maybe_sign(
            {"print": {"command": "fan_speed_set"}}, cert_id, key
        )
        assert isinstance(out, dict)
        assert set(out) == {"header", "print"}
        header = out["header"]
        assert header["sign_alg"] == "RSA_SHA256"
        assert header["sign_ver"] == "v1.0"
        assert header["cert_id"] == cert_id
        assert header["sign_string"]
        # The signature must verify against the reference byte form.
        to_sign = '{ "print": ' + json.dumps(out["print"]) + "}"
        key.public_key().verify(
            base64.b64decode(header["sign_string"]),
            to_sign.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        assert header["payload_len"] == len(to_sign.encode("utf-8"))

    def test_no_key_passthrough(self, signing_mod, rsa_material):
        # key=None must pass the payload through unsigned.
        cert_pem, _ = rsa_material
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"print": {"command": "fan_speed_set"}}
        assert signing_mod.maybe_sign(payload, cert_id, None) == payload

    def test_param_encrypted_when_device_key_set(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        device_key = signing_mod.public_key_from_cert_pem(cert_pem)
        out = signing_mod.maybe_sign(
            {"print": {"command": "gcode_line", "param": "M106 P10 S0\n"}},
            cert_id,
            key,
            device_key=device_key,
        )
        # The encrypted field is added; plaintext param is kept as-is.
        assert "param_enc" in out["print"]
        assert out["print"]["param"] == "M106 P10 S0\n"
        # The signature covers the envelope including the *_enc field.
        to_sign = '{ "print": ' + json.dumps(out["print"]) + "}"
        key.public_key().verify(
            base64.b64decode(out["header"]["sign_string"]),
            to_sign.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )

    def test_sign_failure_passes_through_unsigned(self, signing_mod, rsa_material):
        # A signing failure must not lose the payload: return it unsigned.
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)

        class Boom:
            def sign(self, *args, **kwargs):
                raise RuntimeError("boom")

        out = signing_mod.maybe_sign(
            {"print": {"command": "fan_speed_set"}}, cert_id, Boom()
        )
        assert out == {"print": {"command": "fan_speed_set"}}

    def test_non_print_payload_passthrough(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"info": {"sequence_id": "0", "command": "get_version"}}
        assert signing_mod.maybe_sign(payload, cert_id, key) == payload


# ---------------------------------------------------------------------------
# sign_command_payload
# ---------------------------------------------------------------------------


class TestSignCommandPayload:
    def test_status_push_passthrough(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        payload = {"print": {"state": "RUNNING"}}
        out = signing_mod.sign_command_payload(payload, cert_pem, key_pem)
        assert out == payload

    def test_command_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.sign_command_payload(
            {"print": {"command": "fan_speed_set"}}, cert_pem, key_pem
        )
        assert isinstance(out, dict)
        assert "header" in out
        assert out["header"]["sign_string"]

    def test_cert_without_key_raises(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        with pytest.raises(ValueError):
            signing_mod.sign_command_payload(
                {"print": {"command": "fan_speed_set"}}, cert_pem, ""
            )

    def test_broken_cert_raises(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.sign_command_payload(
                {"print": {"command": "fan_speed_set"}}, "broken", "key"
            )

    def test_no_material_passthrough(self, signing_mod):
        payload = {"print": {"command": "fan_speed_set"}}
        assert signing_mod.sign_command_payload(payload, "", "") == payload


# ---------------------------------------------------------------------------
# get_version injection
# ---------------------------------------------------------------------------


class TestInjectAppCertInstall:
    # The real request shape: pybambu commands.GET_VERSION.
    GET_VERSION = {"info": {"sequence_id": "0", "command": "get_version"}}

    def test_injected_on_get_version(self, signing_mod):
        out = signing_mod._inject_app_cert_install(
            dict(self.GET_VERSION), "CERT", "CRL"
        )
        assert out["security"]["command"] == "app_cert_install"
        assert out["security"]["app_cert"] == "CERT"
        assert out["security"]["crl"] == "CRL"
        # The original request is untouched.
        assert out["info"] == self.GET_VERSION["info"]

    def test_existing_security_not_clobbered(self, signing_mod):
        payload = {**self.GET_VERSION, "security": {"command": "other"}}
        out = signing_mod._inject_app_cert_install(payload, "CERT", "CRL")
        assert out["security"] == {"command": "other"}

    def test_no_injection_without_crl(self, signing_mod):
        payload = dict(self.GET_VERSION)
        assert signing_mod._inject_app_cert_install(payload, "CERT", "") == payload

    def test_no_injection_on_other_info_commands(self, signing_mod):
        payload = {"info": {"sequence_id": "0", "command": "pushmsg"}}
        assert signing_mod._inject_app_cert_install(payload, "CERT", "CRL") == payload


# ---------------------------------------------------------------------------
# rewrite_payload (end-to-end)
# ---------------------------------------------------------------------------


class TestRewritePayload:
    def test_status_push_flags_cleared_unsigned(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"print": {"fun": "3EC1AFFF9CFF", "state": "RUNNING"}},
            cert_pem,
            key_pem,
            "",
        )
        assert "header" not in out
        assert int(out["print"]["fun"], 16) & 0x20000000 == 0

    def test_command_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"print": {"command": "fan_speed_set", "speed": 5000}},
            cert_pem,
            key_pem,
            "",
        )
        assert isinstance(out, dict)
        header = out["header"]
        assert header["sign_string"]
        # The signature must verify against the reference byte form.
        to_sign = '{ "print": ' + json.dumps(out["print"]) + "}"
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
        key.public_key().verify(
            base64.b64decode(header["sign_string"]),
            to_sign.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        assert header["payload_len"] == len(to_sign.encode("utf-8"))

    def test_command_payload_broken_cert_returns_none(self, signing_mod):
        assert (
            signing_mod.rewrite_payload(
                {"print": {"command": "gcode_line", "line": "M105"}},
                "broken",
                "",
                "",
                is_to_printer=True,
            )
            is None
        )

    def test_command_payload_missing_key_returns_none(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        assert (
            signing_mod.rewrite_payload(
                {"print": {"command": "fan_speed_set"}}, cert_pem, "", ""
            )
            is None
        )

    def test_received_command_payload_never_signed(self, signing_mod):
        # Even with valid material, payloads received from the printer
        # carrying a 'command' key are not signed.
        payload = {"print": {"command": "some_report"}}
        out = signing_mod.rewrite_payload(
            payload, "", "", "", is_to_printer=False
        )
        assert out == payload

    def test_received_command_payload_broken_material_ok(self, signing_mod):
        # Received payloads never touch signing material, so broken
        # material must not cause a failure.
        payload = {"print": {"command": "some_report", "flag3": 0x10}}
        out = signing_mod.rewrite_payload(
            payload, "broken", "broken", "", is_to_printer=False
        )
        assert out == {"print": {"command": "some_report", "flag3": 0}}

    def test_status_push_no_material_flags_cleared(self, signing_mod):
        out = signing_mod.rewrite_payload(
            {"print": {"fun": "20000000"}}, "", "", ""
        )
        assert out == {"print": {"fun": "0"}}

    def test_get_version_injection(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"info": {"sequence_id": "0", "command": "get_version"}},
            cert_pem,
            key_pem,
            "CRL",
        )
        assert out["security"]["command"] == "app_cert_install"

    def test_non_dict_payload_returns_none(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        assert signing_mod.rewrite_payload("junk", cert_pem, key_pem, "") is None

    def test_passthrough_without_material(self, signing_mod):
        payload = {"foo": 1}
        assert signing_mod.rewrite_payload(payload, "", "", "") == payload


class TestCommandErrorLogging:
    def test_nonzero_errno_logged_as_error(self, signing_mod, caplog):
        # Printer command failure report using "errno": errno != 0.
        payload = {
            "print": {
                "command": "set_fan",
                "errno": 3,
                "fan_index": 10,
                "is_from_mqtt": True,
                "reason": "fan blocked",
                "sequence_id": "2019",
                "speed": 100,
                "timestamp": 1797998358829,
            }
        }
        with caplog.at_level("ERROR"):
            out = signing_mod.rewrite_payload(
                payload, "", "", "", is_to_printer=False
            )
        assert out == payload  # pass-through, still logged
        assert any(
            "set_fan" in r.getMessage()
            and "fan blocked" in r.getMessage()
            for r in caplog.records
        )

    def test_err_code_failure_logged(self, signing_mod, caplog):
        # Real printer failure report: err_code + result "failed" (e.g.
        # MQTT signature verification failure), no errno field at all.
        payload = {
            "print": {
                "command": "gcode_line",
                "err_code": 84033545,
                "is_from_mqtt": True,
                "param": "M106 P10 S0\n",
                "reason": "mqtt message verify failed",
                "result": "failed",
                "sequence_id": "0",
            }
        }
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payload(
                payload, "", "", "", is_to_printer=False
            )
        assert any(
            "err_code=84033545" in r.getMessage()
            and "gcode_line" in r.getMessage()
            and "mqtt message verify failed" in r.getMessage()
            for r in caplog.records
        )

    def test_result_failed_without_err_code_logged(self, signing_mod, caplog):
        # "result": "failed" alone also marks a command failure.
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payload(
                {"print": {"command": "set_fan", "result": "failed"}},
                "", "", "", is_to_printer=False,
            )
        assert any("set_fan" in r.getMessage() for r in caplog.records)

    def test_success_result_not_logged(self, signing_mod, caplog):
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payload(
                {"print": {"command": "set_fan", "result": "ok"}},
                "", "", "", is_to_printer=False,
            )
        assert caplog.records == []

    def test_zero_errno_not_logged(self, signing_mod, caplog):
        payload = {"print": {"command": "set_fan", "errno": 0, "reason": ""}}
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payload(
                payload, "", "", "", is_to_printer=False
            )
        assert caplog.records == []

    def test_non_print_errno_ignored(self, signing_mod, caplog):
        # 'errno' outside a print section (e.g. a status section) is not
        # a command error.
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payload(
                {"mc_print": {"errno": 2}}, "", "", "", is_to_printer=False
            )
        assert caplog.records == []
