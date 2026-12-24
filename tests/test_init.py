"""Tests for the service-side orchestration (rewrite_payload_sync).

rewrite_payload_sync lives in custom_components/bambu_mqtt_proxy/__init__.py,
which imports Home Assistant. The HA-dependent imports are stubbed so the
module can be loaded in isolation, mirroring conftest.py's importlib
loading of signing.py.
"""

import importlib
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent



def _stub_ha_modules():
    """Install minimal stubs for the homeassistant modules __init__.py
    imports. Only attributes referenced at import time need to exist;
    rewrite_payload_sync itself never calls into HA."""
    if "homeassistant" in sys.modules:
        return

    def _make(name, **attrs):
        mod = types.ModuleType(name)
        mod.__path__ = []
        for key, value in attrs.items():
            setattr(mod, key, value)
        sys.modules[name] = mod

    _make("homeassistant")
    _make("homeassistant.config_entries", ConfigEntry=object)
    _make("homeassistant.const", Platform=object)
    _make(
        "homeassistant.core",
        HomeAssistant=object,
        ServiceResponse=dict,
        ServiceCall=object,
        SupportsResponse=type("SupportsResponse", (), {"ONLY": 1}),
    )
    _make("homeassistant.helpers")
    _make("homeassistant.helpers.config_validation", string=str, boolean=bool)
    _make("homeassistant.helpers.typing", ConfigType=dict)


def _load_init():
    """Load __init__.py as a standalone module with HA stubbed out."""
    _stub_ha_modules()
    init_path = REPO_ROOT / "custom_components" / "bambu_mqtt_proxy" / "__init__.py"
    spec = importlib.util.spec_from_file_location("init_under_test", init_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["init_under_test"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def init_mod():
    """The __init__ module under test (HA stubs installed)."""
    return _load_init()


@pytest.fixture()
def env(init_mod, rsa_material):
    """(init module, const module, entry data with real signing material)."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    const_mod = importlib.import_module("custom_components.bambu_mqtt_proxy.const")
    cert_pem, key_pem = rsa_material
    entry_data = {
        const_mod.CONF_SLICER_CERT: cert_pem,
        const_mod.CONF_SLICER_KEY: key_pem,
        const_mod.CONF_SLICER_CRL: "CRL",
    }
    return init_mod, const_mod, entry_data, cert_pem


class _FakeServices:
    """Mirrors hass.services so async_call routes to the fake capture."""

    def __init__(self, hass):
        self._hass = hass

    async def async_call(self, domain, service, service_data=None, **kwargs):
        self._hass.service_calls.append((domain, service, service_data))


class TestGetVersionSendJson:
    @pytest.mark.asyncio
    async def test_handler_sends_cert_install_via_send_json(self, init_mod, env):
        _, const, entry_data, cert_pem = env
        hass = FakeHass()
        hass.services = _FakeServices(hass)
        entry = types.SimpleNamespace(entry_id="e1", data=entry_data)

        async def fake_add_executor_job(fn, *args):
            return fn(*args)

        hass.async_add_executor_job = fake_add_executor_job
        registered = []
        hass.services.async_register = (
            lambda domain, service, handler, **kw: registered.append(handler)
        )
        await init_mod.async_setup_entry(hass, entry)
        handler = registered[0]

        request = json.dumps({"info": {"sequence_id": "0", "command": "get_version"}})
        out = await handler(
            types.SimpleNamespace(
                data={const.ATTR_PAYLOAD: request, const.ATTR_SERIAL: "SERIAL_A"}
            )
        )

        assert out == {"payload": None}
        assert len(hass.service_calls) == 1
        domain, service, data = hass.service_calls[0]
        assert domain == "bambu_lab"
        assert service == const.SERVICE_SEND_JSON
        assert data[const.ATTR_SERIAL] == "SERIAL_A"
        install = json.loads(data[const.ATTR_PAYLOAD])
        assert install["security"]["command"] == "app_cert_install"
        assert install["security"]["app_cert"] == cert_pem

    @pytest.mark.asyncio
    async def test_handler_sends_nothing_for_normal_payload(self, init_mod, env):
        _, const, entry_data, _ = env
        hass = FakeHass()
        hass.services = _FakeServices(hass)
        entry = types.SimpleNamespace(entry_id="e1", data=entry_data)

        async def fake_add_executor_job(fn, *args):
            return fn(*args)

        hass.async_add_executor_job = fake_add_executor_job
        registered = []
        hass.services.async_register = (
            lambda domain, service, handler, **kw: registered.append(handler)
        )
        await init_mod.async_setup_entry(hass, entry)
        handler = registered[0]

        command = json.dumps({"print": {"command": "some_report"}})
        out = await handler(
            types.SimpleNamespace(
                data={
                    const.ATTR_PAYLOAD: command,
                    const.ATTR_SERIAL: "SERIAL_A",
                    const.ATTR_TO_PRINTER: False,
                }
            )
        )
        assert out == {"payload": None}
        assert hass.service_calls == []


class FakeHass:
    """Minimal hass stand-in exposing only the data dict."""

    def __init__(self):
        self.data = {}
        self.service_calls = []


class TestUnload:
    @pytest.mark.asyncio
    async def test_service_unregistered_when_last_entry_unloads(self, init_mod, env):
        _, const, entry_data, _ = env
        hass = FakeHass()
        hass.services = _FakeServices(hass)
        removed = []

        def fake_register(domain, service, handler, **kw):
            pass

        def fake_has_service(domain, service):
            return True

        def fake_remove(domain, service):
            removed.append((domain, service))

        hass.services.async_register = fake_register
        hass.services.has_service = fake_has_service
        hass.services.async_remove = fake_remove

        entry = types.SimpleNamespace(entry_id="e1", data=entry_data)
        await init_mod.async_setup_entry(hass, entry)
        assert await init_mod.async_unload_entry(hass, entry)

        assert (const.DOMAIN, const.SERVICE_REWRITE_JSON) in removed


def _cert_install_report(cert_pem):
    return json.dumps(
        {"print": {"command": "app_cert_install", "printer_cert": cert_pem}}
    )


def _signed_bytes(signing_mod, wire: str) -> tuple[dict, bytes]:
    """Return (header, exact signed bytes) for a maybe_sign wire string."""
    prefix = '{"header":'
    rest = wire[len(prefix) :]
    header, sep, print_part = rest.partition(',"print":')
    assert sep
    return json.loads(header), ('{"print":' + print_part).encode("utf-8")


class TestRewritePayloadSyncSerialKeying:
    def test_device_cert_stored_per_serial(self, init_mod, env):
        _, const, entry_data, cert_pem = env

        report = _cert_install_report(cert_pem)
        hass = FakeHass()
        init_mod.rewrite_payload_sync(hass, entry_data, report, "SERIAL_A", True)

        # A second printer's certificate is stored under its own key and
        # does not displace the first.
        init_mod.rewrite_payload_sync(hass, entry_data, report, "SERIAL_B", True)
        store = hass.data[const.DOMAIN][const.DATA_DEVICE_CERTS]
        assert "SERIAL_A" in store
        assert "SERIAL_B" in store

    def test_cert_captured_from_printer_usable_for_commands(self, init_mod, env, signing_mod):
        # Regression: the app_cert_install report arrives FROM the printer
        # (to_printer=False) while the commands needing its cert go TO
        # it (to_printer=True); the key must not include the direction.
        _, const, entry_data, cert_pem = env
        hass = FakeHass()
        init_mod.rewrite_payload_sync(
            hass, entry_data, _cert_install_report(cert_pem), "SERIAL_A", False
        )
        assert "SERIAL_A" in hass.data[const.DOMAIN][const.DATA_DEVICE_CERTS]

        command = json.dumps({"print": {"command": "gcode_line", "param": "M105"}})
        out = init_mod.rewrite_payload_sync(hass, entry_data, command, "SERIAL_A", True)
        assert out["payload"] is not None
        _, to_sign_bytes = _signed_bytes(signing_mod, out["payload"])
        section = json.loads(to_sign_bytes[len(b'{"print":') : -1])
        assert "param_enc" in section

    def test_no_cert_for_serial_raises(self, init_mod, env):
        _, _, entry_data, _ = env
        command = json.dumps({"print": {"command": "fan_speed_set", "speed": 5000}})
        hass = FakeHass()
        # SERIAL_A never reported its certificate: signing must raise.
        with pytest.raises(ValueError):
            init_mod.rewrite_payload_sync(hass, entry_data, command, "SERIAL_A", True)