"""Experimental BLUETTI app-compatible IoT MQTT transport for AC500.

Reverse engineered from BLUETTI Android 3.1.3:
- cloud broker: ssl://iot.bluettipower.com:18760
- publish topic: SUB/<model>/<subSn>
- subscribe topic: PUB/<model>/<subSn>
- AC500 Charging Switch: Modbus register 3011, value 0/1
- AC500 Max Grid Input Current: register 3019, integer amps
- single-register writes use Modbus RTU function 0x06
- legacy IoT payload: 01F80F + register(2B) + 5 zero bytes + Modbus RTU frame

This module intentionally fails closed: if app-compatible IoT authentication cannot
be established, the rest of the official integration keeps working and the two
experimental entities remain unavailable.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import hashlib
import logging
import os
import re
import ssl
import tempfile
import time
import uuid
from urllib.parse import urlparse

import aiohttp
import paho.mqtt.client as mqtt

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.hazmat.primitives.serialization import pkcs12

_LOGGER = logging.getLogger(__name__)

_GATEWAY = "https://gw.bluettipower.com"
_APP_KEY = "1783AF460D4D0615365940C9D3A"
_APP_VERSION = "3.1.3"
_UTC_PATH = "/api/midppkic/cert/app/v2/now/utc-time"
_PFX_PATH = "/api/midppkic/cert/app/v1/pfx"
_REMOTE_SEARCH_PATH = "/api/blusmartprod/device/basic/v1/deviceRemoteSearch"
_DEFAULT_IOT_SERVER = "ssl://iot.bluettipower.com:18760"

_BLUETTI_MQTT_ROOTS_PEM = r"""-----BEGIN CERTIFICATE-----
MIIERTCCA0OgAwIBAgIJANrtyJAoaK82MA0GCSqGSIb3DQEBCwUAMIHOMQswCQYD
VQQGEwJDTjESMBAGA1UECAwJR3Vhbmdkb25nMREwDwYDVQQHDAhTaGVuemhlbjEq
MCgGA1UECgwhU2hlbnpoZW4gUG93ZXJPYWsgTmV3ZW5lciBDby4sbHRkMSowKAYD
VQQLDCFTaGVuemhlbiBQb3dlck9hayBOZXdlbmVyIENvLixsdGQxGzAZBgNVBAMM
ElBvd2VyT2FrICYgQkxVRVRUSTEjMCEGCSqGSIb3DQEJARYUeHVsaWFuZ0Bwb3dl
cm9hay5uZXQwIBcNMjIxMDIwMDI1NzQ5WhgPMjEyMjA5MjYwMjU3NDlaMIHOMQsw
CQYDVQQGEwJDTjESMBAGA1UECAwJR3Vhbmdkb25nMREwDwYDVQQHDAhTaGVuemhl
bjEqMCgGA1UECgwhU2hlbnpoZW4gUG93ZXJPYWsgTmV3ZW5lciBDby4sbHRkMSow
KAYDVQQLDCFTaGVuemhlbiBQb3dlck9hayBOZXdlbmVyIENvLixsdGQxGzAZBgNV
BAMMElBvd2VyT2FrICYgQkxVRVRUSTEjMCEGCSqGSIb3DQEJARYUeHVsaWFuZ0Bw
b3dlcm9hay5uZXQwggEKMA0GCSqGSIb3DQEBAQUAA4H4ADCB9AKB7ACuMN2LWTp2
a9PYQBdaVi9FusG3xH/bm22Xft+8VZNgSA/e6AxIr+3dfKwPNcrIrSyOzY0zJcU9
O2NhU9hUchIXAclTiDMcuztgCTeBPiY14DCVXZBwMk0GhuxAgBJ4m/77kQihygZk
8PL5k58RDxJ6DMbVY460sCpFyt0fZ6v/lkrrF//9CJPMfH5g+NLNLvalzuX7lDVN
/z2+vtvX69Tid7E70jA0tqZUIlUKV9Lca2aft9JndGjhsSKVRWJWkJMsvHldfaYL
Dy4u97v5PL+M5EeZf+Odant2PcTnEVxFPXE2PfAMBVlmO9QHAgMBAAGjUDBOMB0G
A1UdDgQWBBQZIdazj1204uVO+0ALgovWhDE5MTAfBgNVHSMEGDAWgBQZIdazj120
4uVO+0ALgovWhDE5MTAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBCwUAA4HsAFCh
N4+H6M1SEE0nJXvJr/GRV9iJPipQy5MEXWNENw575LWaom+MJDnKrpjfO/rBSVc5
mEbI7QkE+K2nfbICPmiURIkhwhhUP4FVhNPvlvC7qadIWfh3wmz47i+SQ3I1Ap62
0HYTFsi6e+4Hem5kjcib4FF8vF0Zv1k/rv4nWXeT9r+w8rUv+toKI2siuGW3FTMk
EOZkXE/nxo7EQEag0c0IvzspsEuEorN4ZgaPrCTVFQCuDtlHtJwwxsqTuxih0VEP
f08eOvNdErQV+3Yrrn2TBf1r642vV8fgw66F2rkB97spLyMzegGyOtk=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIERTCCA0OgAwIBAgIJAJ3GLKw3oA0dMA0GCSqGSIb3DQEBCwUAMIHOMQswCQYD
VQQGEwJDTjESMBAGA1UECAwJR3Vhbmdkb25nMREwDwYDVQQHDAhTaGVuemhlbjEq
MCgGA1UECgwhU2hlbnpoZW4gUG93ZXJPYWsgTmV3ZW5lciBDby4sbHRkMSowKAYD
VQQLDCFTaGVuemhlbiBQb3dlck9hayBOZXdlbmVyIENvLixsdGQxGzAZBgNVBAMM
ElBvd2VyT2FrICYgQkxVRVRUSTEjMCEGCSqGSIb3DQEJARYUeHVsaWFuZ0Bwb3dl
cm9hay5uZXQwIBcNMjIxMDI3MDkzNTI4WhgPMjEyMjEwMDMwOTM1MjhaMIHOMQsw
CQYDVQQGEwJDTjESMBAGA1UECAwJR3Vhbmdkb25nMREwDwYDVQQHDAhTaGVuemhl
bjEqMCgGA1UECgwhU2hlbnpoZW4gUG93ZXJPYWsgTmV3ZW5lciBDby4sbHRkMSow
KAYDVQQLDCFTaGVuemhlbiBQb3dlck9hayBOZXdlbmVyIENvLixsdGQxGzAZBgNV
BAMMElBvd2VyT2FrICYgQkxVRVRUSTEjMCEGCSqGSIb3DQEJARYUeHVsaWFuZ0Bw
b3dlcm9hay5uZXQwggEKMA0GCSqGSIb3DQEBAQUAA4H4ADCB9AKB7AC4yfN3BxK9
IN2e6+M1nKCibRJFmYG/11rqgaHPPy4VD0AFMc+53O1d9K0Oq4qByIL32cucxYAZ
+Gl66dI4obHqodiLPFFOZ2/vElEzRNzLa0d+wPTQLvZ5lUTM+4e+XAQ7qeZ2YPBN
zKvednZU9ZnZRyRXuGV+csdbKFcVlBQ7abczc6tU2N75fykZViHsYRFaqnibqcsZ
gBY9ThjQYAJE3psjzyWLuPoF2TsKxLsFIMv1rLvAOw6ZQK6GWQpx8iVn9XiHPa/y
uZULOlYzINXfSyZHjOwX61Fcg016NMMpXKftanDwl69pnxz7AgMBAAGjUDBOMB0G
A1UdDgQWBBR48Bc0fBsNOh++enJClU0Iom5+JjAfBgNVHSMEGDAWgBR48Bc0fBsN
Oh++enJClU0Iom5+JjAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBCwUAA4HsAEfW
yygQSfYCYGGn83k5X7wEkTDtAgyL01bjF6YmlLJNFoR0WfaJbGTowFMftGpFisxe
H3YbjRTsz3nZrS9RD7EVTQl94yaxgFXg9gFVAeh8AdJAEc47Toe1h4VX5Wo0cGXC
G/gtQL7ewCsM0r8sRhClc+Fs5rnAZofd3tq+PwZpM6eT0VlL++ZcsHqqUvO9RLyB
1VT94wUmiI7MSWEwWp11Shfe7VfIkSxapXfR41NqVWuTwiCz/XcyQYb6seZw5ZCU
q9Hx8Y7wLHcnT99EL9f524b/QAzEDZVHvXayscPWtzXFal6JDfS5jKA=
-----END CERTIFICATE-----
"""

_GRID_CHARGE_REGISTER = 3011
_GRID_MAX_CURRENT_REGISTER = 3019
_V2_GRID_CHARGE_REGISTER = 2207
_V2_GRID_CHARGE_BASE_REGISTER = 2008
_V2_GRID_MAX_CURRENT_REGISTER = 2214
_V2_AC_SWITCH_REGISTER = 2011
_V2_DC_SWITCH_REGISTER = 2012

_CLASSIC_WORKING_MODE_REGISTER = 3001
_CLASSIC_TIME_OF_USE_REGISTER = 3013
_CLASSIC_TIME_SETTINGS_BASE = 3039
_V2_WORKING_MODE_REGISTER = 2005
_V2_TIME_OF_USE_REGISTER = 2029
_V2_TIME_SETTINGS_BASE = 2030
_TIME_SETTINGS_SLOTS = 6
_CUSTOMIZED_UPS_MODE = 1
_CLASSIC_TIME_SLOT_TYPES = {"Disabled": 0, "Off-Peak": 1, "Peak": 2}
_V2_TIME_SLOT_TYPES = {"Disabled": 0, "Off-Peak": 1, "Peak": 2}

_PACK_COUNT_REGISTER = 91
_PACK_SELECTOR_REGISTER = 3006
_PACK_NUMBER_REGISTER = 96
_PACK_COUNT_MAX = 6

# Known classic BLUETTI per-pack layouts.  They are discovered by probing the
# register semantics, not by checking the product model:
#   voltage register, SOC register, voltage divisor
_PACK_LAYOUTS = (
    (98, 99, 100),
    (92, 94, 10),
)


class BluettiIotClient:
    def __init__(
        self,
        hass,
        http_session: aiohttp.ClientSession,
        access_token: str,
        entry_id: str,
        iot_username: str | None = None,
        iot_password: str | None = None,
        iot_phone_country: str = "",
        iot_country: str = "",
    ):
        self._hass = hass
        self._session = http_session
        self._token = access_token or ""
        self._mqtt_token = self._token
        self._iot_username = (iot_username or "").strip()
        self._iot_password = iot_password or ""
        self._iot_phone_country = (iot_phone_country or "").strip()
        self._iot_country = (iot_country or "").strip()
        self._entry_id = entry_id
        # Base gateway used by Android-compatible read-only discovery calls.
        # Keep it explicit on the instance because remote credential discovery
        # uses self._gateway.
        self._gateway = _GATEWAY
        self._device_id = hashlib.md5(
            f"BLUETTI_HA&{entry_id}".encode("utf-8")
        ).hexdigest().upper()

        self._devices = {}
        self._devices_by_sn = {}
        self._capabilities: dict[str, dict] = {}
        self._capabilities_by_sn: dict[str, dict] = {}
        self._api_battery_limits: dict[str, int] = {}
        self._api_expansion_battery_limits: dict[str, int] = {}
        # BLUETTI read responses (function 0x03) do not echo the register
        # address. Correlate them with the ordered read requests per topic.
        self._pending_reads: dict[str, list[tuple[int, int | None, asyncio.Future | None]]] = {}
        self._mqtt = None
        self._poll_task = None
        self._battery_poll_task = None
        self._time_poll_task = None
        self._connected_event = asyncio.Event()
        self._stopping = False
        self._temp_files: list[str] = []
        self.connected = False
        self._utc_time = None

    def register_device(self, device) -> None:
        # Temporary fallback. Android obtains the real subSn/topic from the
        # smart-product device-info API; async_start() resolves it before MQTT
        # subscription/publication.  Do not assume a specific product model.
        model = str(getattr(device, "model", "") or "BLUETTI").strip()
        topic = f"{model}/{device.sn}"
        self._devices[topic] = device
        self._devices_by_sn[str(device.sn)] = device

    async def async_start(self) -> None:
        _LOGGER.debug(
            "BLUETTI IoT START entered devices=%s stopping=%s",
            len(self._devices),
            self._stopping,
        )

        if not self._devices or self._stopping:
            _LOGGER.warning(
                "BLUETTI IoT START aborted devices=%s stopping=%s",
                len(self._devices),
                self._stopping,
            )
            return

        stage = "device-topic-discovery"
        try:
            await self._async_resolve_device_topics()

            if self._iot_username and self._iot_password:
                stage = "mobile-access-token"
                self._mqtt_token = await self._async_get_mobile_access_token()
            else:
                _LOGGER.warning(
                    "BLUETTI IoT mobile credentials are not configured; "
                    "using OAuth access token as legacy fallback. Configure "
                    "IoT credentials in the integration options for Android-compatible MQTT authentication."
                )

            stage = "credentials"
            _LOGGER.debug("BLUETTI IoT CREDENTIALS begin")
            credentials = await self._async_build_credentials()
            _LOGGER.debug(
                "BLUETTI IoT CREDENTIALS end result=%s",
                "ok" if credentials is not None else "none",
            )
            if credentials is None:
                _LOGGER.error(
                    "BLUETTI IoT INIT ERROR stage=credentials "
                    "type=RuntimeError message=credential builder returned None"
                )
                return

            ssl_context, server_uri, username, password = credentials
            _LOGGER.debug(
                "BLUETTI IoT CREDENTIALS ready; proceeding to MQTT"
            )

            stage = "mqtt-client-start"
            connected = False

            # Android 3.1.3 never calls MqttConnectOptions.setMqttVersion().
            # Eclipse Paho Java therefore uses MQTT_VERSION_DEFAULT, which
            # attempts MQTT 3.1.1 and can fall back to MQTT 3.1. Mirror that
            # behavior explicitly with paho-mqtt Python.
            for protocol_name, protocol in (
                ("3.1.1", mqtt.MQTTv311),
                ("3.1", mqtt.MQTTv31),
            ):
                self._connected_event.clear()
                _LOGGER.debug(
                    "BLUETTI IoT MQTT attempting protocol=%s",
                    protocol_name,
                )

                connect_password = password
                if (
                    not str(password).startswith("rmt:")
                    and getattr(self, "_mqtt_totp_first", None)
                    and getattr(self, "_mqtt_totp_second", None)
                ):
                    bootstrap_raw = int(
                        getattr(self, "_mqtt_totp_bootstrap_time", int(time.time()))
                    )
                    bootstrap_seconds = (
                        bootstrap_raw / 1000.0
                        if bootstrap_raw > 9_999_999_999
                        else float(bootstrap_raw)
                    )
                    anchor = float(
                        getattr(self, "_mqtt_totp_bootstrap_monotonic", time.monotonic())
                    )
                    elapsed = max(0.0, time.monotonic() - anchor)
                    bluetti_now_seconds = bootstrap_seconds + elapsed
                    refreshed = self._generate_totp(
                        self._mqtt_totp_first,
                        self._mqtt_totp_second,
                        int(bluetti_now_seconds * 1000),
                    )
                    connect_password = refreshed

                await self._hass.async_add_executor_job(
                    self._start_mqtt_blocking,
                    ssl_context,
                    server_uri,
                    username,
                    connect_password,
                    protocol,
                )

                stage = f"mqtt-connect-wait-{protocol_name}"
                try:
                    async with asyncio.timeout(10):
                        await self._connected_event.wait()
                    connected = True
                    break
                except TimeoutError:
                    _LOGGER.warning(
                        "BLUETTI IoT MQTT no CONNACK with protocol=%s; "
                        "trying fallback if available",
                        protocol_name,
                    )
                    client = self._mqtt
                    self._mqtt = None
                    if client is not None:
                        try:
                            await self._hass.async_add_executor_job(
                                client.disconnect
                            )
                        except Exception:
                            pass
                        try:
                            client.loop_stop()
                        except Exception:
                            pass
                    self.connected = False

            if not connected:
                _LOGGER.error(
                    "BLUETTI IoT INIT ERROR stage=%s type=TimeoutError "
                    "message=MQTT broker returned no CONNACK for MQTT 3.1.1 "
                    "or MQTT 3.1",
                    stage,
                )
                await self.async_stop()
                return

            stage = "capability-discovery"
            await self._async_discover_capabilities()

            stage = "poll-start"
            self._poll_task = self._hass.async_create_task(self._poll_loop())
            self._battery_poll_task = self._hass.async_create_task(
                self._battery_poll_loop()
            )
            self._time_poll_task = self._hass.async_create_task(
                self._time_poll_loop()
            )

        except Exception as err:
            _LOGGER.error(
                "BLUETTI IoT INIT ERROR stage=%s type=%s message=%s",
                stage,
                type(err).__name__,
                str(err),
            )
            _LOGGER.debug("BLUETTI IoT initialization traceback", exc_info=True)

    async def _async_resolve_device_topics(self) -> None:
        """Resolve Android app MQTT topics/subSn using findBySN."""
        resolved = {}

        for sn, device in self._devices_by_sn.items():
            path = f"/api/blusmartprod/device/basic/v1/findBySN/{sn}"
            url = f"{_GATEWAY}{path}"

            try:
                async with self._session.get(
                    url,
                    headers=self._base_headers(),
                ) as response:
                    text = await response.text()
                    if response.status < 200 or response.status >= 300:
                        _LOGGER.warning(
                            "BLUETTI IoT topic discovery HTTP %s sn=%s path=%s",
                            response.status,
                            sn,
                            path,
                        )
                        continue
                    try:
                        data = await response.json(content_type=None)
                    except Exception:
                        _LOGGER.warning(
                            "BLUETTI IoT topic discovery invalid JSON sn=%s "
                            "body=%s",
                            sn,
                            text[:300],
                        )
                        continue
            except Exception as err:
                _LOGGER.warning(
                    "BLUETTI IoT topic discovery failed sn=%s type=%s "
                    "message=%s",
                    sn,
                    type(err).__name__,
                    str(err),
                )
                continue

            explicit_topics: list[str] = []
            sub_sns: list[str] = []
            models: list[str] = []
            associated_sub_sns: list[str] = []
            associated_topics: list[str] = []
            battery_limit_hints: list[tuple[int, int]] = []
            expansion_battery_limit_hints: list[tuple[int, int]] = []

            def walk(value, parent_key=""):
                if isinstance(value, dict):
                    # Preserve relationships inside one API object instead of
                    # flattening every subSn/topic globally. Some accounts
                    # return multiple IoT sub-devices for the same model.
                    scalar_items = {
                        str(key).replace("_", "").lower(): str(child)
                        for key, child in value.items()
                        if isinstance(child, (str, int, float))
                        and str(child)
                    }
                    object_serials = {
                        item
                        for key, item in scalar_items.items()
                        if key in {
                            "sn",
                            "serial",
                            "serialnumber",
                            "devicesn",
                            "mainsn",
                            "productsn",
                        }
                    }
                    if str(sn) in object_serials:
                        for key, item in scalar_items.items():
                            if key in {
                                "subsn",
                                "subdevicesn",
                                "subdevicesnfull",
                                "iotsn",
                                "iotsncode",
                            }:
                                if item not in associated_sub_sns:
                                    associated_sub_sns.append(item)
                            elif key in {
                                "mqtttopic",
                                "devicetopic",
                                "devicecurrenttopic",
                            }:
                                if item not in associated_topics:
                                    associated_topics.append(item)

                    for key, child in value.items():
                        key_norm = str(key).replace("_", "").lower()

                        if isinstance(child, (int, float, str)):
                            try:
                                count_value = int(child)
                            except (TypeError, ValueError):
                                count_value = 0
                            if 1 <= count_value <= _PACK_COUNT_MAX:
                                is_battery_key = any(
                                    token in key_norm
                                    for token in ("pack", "battery", "package", "expansion")
                                )
                                if is_battery_key:
                                    is_expansion_key = (
                                        "expansion" in key_norm
                                        or "external" in key_norm
                                        or "extend" in key_norm
                                        or "extra" in key_norm
                                    )
                                    if is_expansion_key and (
                                        "max" in key_norm
                                        or "maximum" in key_norm
                                        or "support" in key_norm
                                        or "count" in key_norm
                                        or "num" in key_norm
                                    ):
                                        expansion_battery_limit_hints.append(
                                            (4, count_value)
                                        )

                                    if "max" in key_norm or "maximum" in key_norm:
                                        battery_limit_hints.append((3, count_value))
                                    elif any(
                                        token in key_norm
                                        for token in ("support", "capacity", "limit")
                                    ):
                                        battery_limit_hints.append((2, count_value))
                                    elif "count" in key_norm or "num" in key_norm:
                                        battery_limit_hints.append((1, count_value))

                        if isinstance(child, str) and child:
                            if key_norm in {
                                "mqtttopic",
                                "devicetopic",
                                "devicecurrenttopic",
                            }:
                                explicit_topics.append(child)
                            elif key_norm in {
                                "subsn",
                                "subdevicesn",
                                "subdevicesnfull",
                                "iotsn",
                                "iotsncode",
                            }:
                                sub_sns.append(child)
                            elif key_norm in {
                                "model",
                                "devicemodel",
                                "modelname",
                            }:
                                models.append(child)

                        if key_norm in {
                            "devicesubstopics",
                            "devicetopiclist",
                            "mqttsubstopics",
                            "substopics",
                        }:
                            if isinstance(child, list):
                                for item in child:
                                    if isinstance(item, str) and item:
                                        explicit_topics.append(item)

                        walk(child, str(key))
                elif isinstance(value, list):
                    for child in value:
                        walk(child, parent_key)

            walk(data)

            if battery_limit_hints:
                priority = max(item[0] for item in battery_limit_hints)
                self._api_battery_limits[str(sn)] = max(
                    value for p, value in battery_limit_hints if p == priority
                )

            if expansion_battery_limit_hints:
                priority = max(
                    item[0] for item in expansion_battery_limit_hints
                )
                self._api_expansion_battery_limits[str(sn)] = max(
                    value
                    for p, value in expansion_battery_limit_hints
                    if p == priority
                )

            candidates = []

            for topic in associated_topics:
                topic = topic.strip()
                if topic.startswith("PUB/"):
                    topic = topic[4:]
                elif topic.startswith("SUB/"):
                    topic = topic[4:]
                if "/" in topic and topic not in candidates:
                    candidates.append(topic)

            for topic in explicit_topics:
                topic = topic.strip()
                if topic.startswith("PUB/"):
                    topic = topic[4:]
                elif topic.startswith("SUB/"):
                    topic = topic[4:]
                if "/" in topic and topic not in candidates:
                    candidates.append(topic)

            configured_model = str(getattr(device, "model", "") or "").strip()
            model = next(
                (
                    str(candidate)
                    for candidate in models
                    if configured_model
                    and str(candidate).casefold() == configured_model.casefold()
                ),
                str(models[0]) if models else (configured_model or "BLUETTI"),
            )
            for sub_sn in associated_sub_sns:
                topic = f"{model}/{sub_sn}"
                if topic not in candidates:
                    candidates.append(topic)

            for sub_sn in sub_sns:
                topic = f"{model}/{sub_sn}"
                if topic not in candidates:
                    candidates.append(topic)

            if len(candidates) > 1:
                _LOGGER.warning(
                    "BLUETTI IoT multiple topic candidates sn=%s "
                    "associated_sub_sns=%s candidates=%s",
                    sn,
                    associated_sub_sns,
                    candidates,
                )

            # Prefer an API object explicitly associated with this generator
            # serial before applying generic model-based matching.
            # then one containing this device SN/subSn. No product-specific
            # model names are hard-coded here.
            associated_identifiers = {
                str(item) for item in associated_sub_sns if str(item)
            }
            selected = next(
                (
                    topic
                    for topic in candidates
                    if any(
                        identifier in topic
                        for identifier in associated_identifiers
                    )
                ),
                None,
            )

            if selected is None:
                selected = next(
                    (
                        topic
                        for topic in candidates
                        if model
                        and topic.split("/", 1)[0].casefold()
                        == model.casefold()
                    ),
                    None,
                )

            if selected is None:
                identifiers = {str(sn), *(str(item) for item in sub_sns)}
                selected = next(
                    (
                        topic
                        for topic in candidates
                        if any(
                            identifier and identifier in topic
                            for identifier in identifiers
                        )
                    ),
                    candidates[0] if candidates else None,
                )

            if selected:
                resolved[selected] = device
                _LOGGER.warning(
                    "BLUETTI IoT topic resolved sn=%s model=%s topic=%s "
                    "associated_sub_sns=%s candidates=%s",
                    sn,
                    model,
                    selected,
                    associated_sub_sns,
                    candidates,
                )
            else:
                fallback = f"{model}/{sn}"
                resolved[fallback] = device
                _LOGGER.warning(
                    "BLUETTI IoT topic discovery returned no MQTT topic/subSn "
                    "for sn=%s; using fallback=%s",
                    sn,
                    fallback,
                )

        if resolved:
            self._devices = resolved

    async def async_stop(self) -> None:
        self._stopping = True

        if self._poll_task:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except (asyncio.CancelledError, Exception):
                pass
            self._poll_task = None

        if self._battery_poll_task:
            self._battery_poll_task.cancel()
            try:
                await self._battery_poll_task
            except (asyncio.CancelledError, Exception):
                pass
            self._battery_poll_task = None

        if self._time_poll_task:
            self._time_poll_task.cancel()
            try:
                await self._time_poll_task
            except (asyncio.CancelledError, Exception):
                pass
            self._time_poll_task = None

        client = self._mqtt
        self._mqtt = None
        self.connected = False
        self._connected_event.clear()

        if client is not None:
            try:
                await self._hass.async_add_executor_job(client.disconnect)
            except Exception:
                pass
            try:
                client.loop_stop()
            except Exception:
                pass

        for filename in self._temp_files:
            try:
                os.unlink(filename)
            except OSError:
                pass
        self._temp_files.clear()

    def _topic_for_device(self, device) -> str | None:
        return next(
            (
                topic
                for topic, mapped_device in self._devices.items()
                if mapped_device is device
            ),
            None,
        )

    def _capabilities_for_device(self, device) -> dict:
        """Return capabilities using serial number as the stable key."""
        sn = str(getattr(device, "sn", "") or "")
        if sn:
            caps = self._capabilities_by_sn.get(sn)
            if caps is not None:
                return caps

        topic = self._topic_for_device(device)
        if topic is None:
            return {}
        return self._capabilities.get(topic, {})

    def _capabilities_for_device(self, device) -> dict:
        """Return capabilities using the device serial number as stable key."""
        sn = str(getattr(device, "sn", "") or "")
        if sn:
            caps = self._capabilities_by_sn.get(sn)
            if caps is not None:
                return caps
        topic = self._topic_for_device(device)
        if topic is None:
            return {}
        return self._capabilities.get(topic, {})

    def entity_supported(self, device, fn_code: str) -> bool:
        """Return whether runtime register discovery found an IoT entity."""
        caps = self._capabilities_for_device(device)
        if fn_code == "IotGridCharge":
            return "grid_charge" in caps
        if fn_code == "IotGridMaxCurrent":
            return "grid_max_current" in caps
        if fn_code == "IotTimeOfUse":
            return "time_control" in caps
        if fn_code.startswith("IotBatteryPack"):
            battery = caps.get("battery")
            if not battery:
                return False
            match = re.match(
                r"IotBatteryPack(\d+)(?:Level|Voltage)$", fn_code
            )
            if not match:
                return False
            pack = int(match.group(1))
            detected = battery.get("detected_packs")
            if detected:
                return pack in detected
            return pack <= int(battery.get("max_count", 0))
        return False

    def get_control_capability(self, device, control: str) -> dict:
        return dict(self._capabilities_for_device(device).get(control, {}))

    def get_battery_pack_max(self, device) -> int:
        """Return the protocol-supported battery-pack count."""
        caps = self._capabilities_for_device(device)

        battery = caps.get("battery")
        if battery:
            detected = battery.get("detected_packs")
            if detected:
                return max(int(pack) for pack in detected)
            try:
                value = int(battery.get("max_count", 0))
            except (TypeError, ValueError):
                value = 0
            return max(0, min(_PACK_COUNT_MAX, value))

        battery_v2 = caps.get("battery_v2")
        if battery_v2:
            detected = battery_v2.get("detected_packs")
            if detected:
                return max(int(pack) for pack in detected)
            try:
                value = int(battery_v2.get("max_count", 0))
            except (TypeError, ValueError):
                value = 0
            return max(0, min(_PACK_COUNT_MAX, value))

        return 0

    def time_settings_supported(self, device) -> bool:
        return "time_control" in self._capabilities_for_device(device)

    def time_of_use_available(self, device) -> bool:
        cap = self._capabilities_for_device(device).get("time_control", {})
        return (
            self.connected
            and bool(cap)
            and int(cap.get("working_mode", -1)) == _CUSTOMIZED_UPS_MODE
        )

    def time_settings_available(self, device) -> bool:
        cap = self._capabilities_for_device(device).get("time_control", {})
        return (
            self.time_of_use_available(device)
            and int(cap.get("enabled", 0)) == 1
        )

    def get_time_setting(self, device, slot: int, endpoint: str):
        cap = self._capabilities_for_device(device).get("time_control", {})
        return cap.get("slot_values", {}).get((slot, endpoint))

    def get_time_setting_range(self, device, slot: int) -> str | None:
        cap = self._capabilities_for_device(device).get("time_control", {})
        values = cap.get("slot_values", {})
        start = values.get((int(slot), "start"))
        end = values.get((int(slot), "end"))
        if start is None or end is None:
            return None
        return (
            f"{start.hour:02d}:{start.minute:02d} - "
            f"{end.hour:02d}:{end.minute:02d}"
        )

    @staticmethod
    def _parse_time_setting_range(value: str):
        import re
        from datetime import time as dt_time

        match = re.fullmatch(
            r"\s*(\d{1,2}):(\d{2})\s*-\s*"
            r"(\d{1,2}):(\d{2})\s*",
            value,
        )
        if match is None:
            raise ValueError(
                "Time Setting must use format HH:MM - HH:MM"
            )

        sh, sm, eh, em = (int(part) for part in match.groups())
        if not (0 <= sh <= 23 and 0 <= eh <= 23):
            raise ValueError("Hours must be between 00 and 23")
        if not (0 <= sm <= 59 and 0 <= em <= 59):
            raise ValueError("Minutes must be between 00 and 59")

        return dt_time(sh, sm), dt_time(eh, em)

    async def async_write_time_setting_range(
        self, device, slot: int, value: str
    ) -> None:
        if not self.time_settings_available(device):
            raise RuntimeError(
                "Time Settings are available only when Working mode is "
                "Customized UPS and Time of Use is enabled"
            )

        slot = int(slot)
        if not 1 <= slot <= _TIME_SETTINGS_SLOTS:
            raise ValueError("Time Setting slot must be between 1 and 6")

        start_value, end_value = self._parse_time_setting_range(value)
        if start_value == end_value:
            raise ValueError(
                f"Time Setting {slot} cannot have identical start/end"
            )

        cap = self._capabilities_for_device(device)["time_control"]

        # Validate the complete candidate range before either hardware write.
        candidate_values = dict(cap.get("slot_values", {}))
        candidate_values[(slot, "start")] = start_value
        candidate_values[(slot, "end")] = end_value
        validation_cap = dict(cap)
        validation_cap["slot_values"] = candidate_values
        self._validate_time_slots(validation_cap)

        topic = self._topic_for_device(device)
        if topic is None:
            raise RuntimeError("No BLUETTI IoT topic is available for this device")

        slot_base = (
            int(cap["base_register"])
            + (slot - 1) * int(cap["stride"])
        )
        write_slave = int(cap.get("write_slave_addr", 1))

        await self._async_write_raw_register(
            topic,
            slot_base + int(cap["start_offset"]),
            self._encode_hhmm(start_value),
            slave_addr=write_slave,
        )
        await self._async_write_raw_register(
            topic,
            slot_base + int(cap["end_offset"]),
            self._encode_hhmm(end_value),
            slave_addr=write_slave,
        )

        await asyncio.sleep(1.0)

        # Read back both values so Home Assistant reflects the hardware state.
        start_raw = await self._async_read_register(
            topic,
            slot_base + int(cap["start_offset"]),
            wait=True,
            slave_addr=int(cap.get("read_slave_addr", 1)),
        )
        end_raw = await self._async_read_register(
            topic,
            slot_base + int(cap["end_offset"]),
            wait=True,
            slave_addr=int(cap.get("read_slave_addr", 1)),
        )

        decoded_start = (
            self._decode_hhmm(start_raw)
            if start_raw is not None
            else None
        )
        decoded_end = (
            self._decode_hhmm(end_raw)
            if end_raw is not None
            else None
        )

        values = cap.setdefault("slot_values", {})
        values[(slot, "start")] = decoded_start or start_value
        values[(slot, "end")] = decoded_end or end_value
        await device.publish_updates()

    def get_time_slot_enabled(self, device, slot: int) -> bool:
        cap = self._capabilities_for_device(device).get("time_control", {})
        slot = int(slot)
        start = cap.get("slot_values", {}).get((slot, "start"))
        end = cap.get("slot_values", {}).get((slot, "end"))
        return start is not None and end is not None

    @staticmethod
    def _time_slot_type_map(cap: dict) -> dict[str, int]:
        if cap.get("protocol") == "v2":
            return _V2_TIME_SLOT_TYPES
        return _CLASSIC_TIME_SLOT_TYPES

    @classmethod
    def _time_slot_type_label(cls, cap: dict, raw: int) -> str:
        for name, code in cls._time_slot_type_map(cap).items():
            if int(raw) == int(code):
                return f"{name} ({code})"
        return f"Unknown ({raw})"

    @classmethod
    def _time_slot_type_code(cls, cap: dict, value: str) -> int:
        mapping = cls._time_slot_type_map(cap)
        for name, code in mapping.items():
            if value in (name, f"{name} ({code})"):
                return int(code)
        raise ValueError(
            "Invalid Time Setting type. Valid values: "
            + ", ".join(f"{name} ({code})" for name, code in mapping.items())
        )

    def get_time_slot_type_options(self, device) -> list[str]:
        cap = self._capabilities_for_device(device).get("time_control", {})
        return [
            f"{name} ({code})"
            for name, code in self._time_slot_type_map(cap).items()
        ]

    def get_time_slot_type(self, device, slot: int) -> str | None:
        cap = self._capabilities_for_device(device).get("time_control", {})
        raw = cap.get("slot_type", {}).get(int(slot))
        if raw is None:
            return None

        mapping = self._time_slot_type_map(cap)
        if int(raw) not in mapping.values():
            serial = getattr(device, "device_id", None) or getattr(
                device, "sn", None
            )
            _LOGGER.warning(
                "BLUETTI IoT unknown Time Settings Type: "
                "serial=%s slot=%s raw=%s protocol=%s",
                serial or "unknown",
                int(slot),
                raw,
                cap.get("protocol", "unknown"),
            )

        return self._time_slot_type_label(cap, int(raw))

    @staticmethod
    def _minutes_of_day(value) -> int:
        return int(value.hour) * 60 + int(value.minute)

    def _validate_time_slots(
        self,
        cap: dict,
        *,
        candidate: tuple[int, str, object] | None = None,
    ) -> None:
        """Validate all enabled slots and reject overlap before writes."""
        slot_values = dict(cap.get("slot_values", {}))
        slot_type = dict(cap.get("slot_type", {}))

        if candidate is not None:
            slot, field, value = candidate
            slot = int(slot)
            if field in ("start", "end"):
                slot_values[(slot, field)] = value
            elif field == "enabled":
                if not bool(value):
                    slot_values.pop((slot, "start"), None)
                    slot_values.pop((slot, "end"), None)
            elif field == "type":
                slot_type[slot] = self._time_slot_type_code(cap, str(value))

        intervals = []
        for slot in range(1, _TIME_SETTINGS_SLOTS + 1):
            if slot_type.get(slot) == self._time_slot_type_map(cap)["Disabled"]:
                continue
            start = slot_values.get((slot, "start"))
            end = slot_values.get((slot, "end"))
            if start is None and end is None:
                continue
            if start is None or end is None:
                raise ValueError(
                    f"Time Setting {slot} must have both start and end"
                )
            start_min = self._minutes_of_day(start)
            end_min = self._minutes_of_day(end)
            if start_min == end_min:
                raise ValueError(
                    f"Time Setting {slot} cannot have identical start/end"
                )

            if end_min > start_min:
                intervals.append((start_min, end_min, slot))
            else:
                intervals.extend(
                    ((start_min, 1440, slot), (0, end_min, slot))
                )

        for i, (a0, a1, aslot) in enumerate(intervals):
            for b0, b1, bslot in intervals[i + 1:]:
                if aslot == bslot:
                    continue
                if max(a0, b0) < min(a1, b1):
                    raise ValueError(
                        "Time Settings overlap: "
                        f"slot {aslot} and slot {bslot}"
                    )

    async def _async_clear_time_slot(
        self, device, slot: int
    ) -> None:
        """Delete a Time Settings slot from hardware and local state."""
        cap = self._capabilities_for_device(device)["time_control"]
        topic = self._topic_for_device(device)
        if topic is None:
            raise RuntimeError("No BLUETTI IoT topic is available for this device")

        base = (
            int(cap["base_register"])
            + (int(slot) - 1) * int(cap["stride"])
        )
        write_slave = int(cap.get("write_slave_addr", 1))

        # Clear the complete record so the slot is removed on hardware rather
        # than merely hiding it in Home Assistant.
        for offset in range(int(cap["stride"])):
            await self._async_write_raw_register(
                topic,
                base + offset,
                0,
                slave_addr=write_slave,
            )

        slot_values = cap.setdefault("slot_values", {})
        slot_values.pop((int(slot), "start"), None)
        slot_values.pop((int(slot), "end"), None)
        cap.setdefault("slot_type", {})[int(slot)] = self._time_slot_type_map(cap)["Disabled"]
        cap.setdefault("slot_enabled", {}).pop(int(slot), None)
        await device.publish_updates()

    async def async_write_time_slot_enabled(
        self, device, slot: int, enabled: bool
    ) -> None:
        if not self.time_settings_available(device):
            raise RuntimeError(
                "Time Settings are available only when Working mode is "
                "Customized UPS and Time of Use is enabled"
            )

        slot = int(slot)
        if not 1 <= slot <= _TIME_SETTINGS_SLOTS:
            raise ValueError("Time Setting slot must be between 1 and 6")

        # Enabled is not an independent user setting: a slot is enabled when
        # both start and end exist. Turning it off means deleting the slot from
        # the device. Turning it on without times is not allowed.
        if enabled:
            cap = self._capabilities_for_device(device)["time_control"]
            start_value = cap.get("slot_values", {}).get((slot, "start"))
            end_value = cap.get("slot_values", {}).get((slot, "end"))
            if start_value is None or end_value is None:
                raise ValueError(
                    "A Time Setting slot becomes enabled automatically after "
                    "both Start and End are defined"
                )
            await device.publish_updates()
            return

        await self._async_clear_time_slot(device, slot)

    async def async_write_time_slot_type(
        self, device, slot: int, slot_type: str
    ) -> None:
        if not self.time_settings_available(device):
            raise RuntimeError(
                "Time Settings are available only when Working mode is "
                "Customized UPS and Time of Use is enabled"
            )

        slot = int(slot)
        if not 1 <= slot <= _TIME_SETTINGS_SLOTS:
            raise ValueError("Time Setting slot must be between 1 and 6")
        cap = self._capabilities_for_device(device)["time_control"]
        raw = self._time_slot_type_code(cap, slot_type)
        disabled_code = self._time_slot_type_map(cap)["Disabled"]

        # Disabled preserves Start/End. Only the type/status field changes.
        if raw != disabled_code:
            self._validate_time_slots(
                cap, candidate=(slot, "type", slot_type)
            )

        topic = self._topic_for_device(device)
        if topic is None:
            raise RuntimeError("No BLUETTI IoT topic is available for this device")

        register = (
            int(cap["base_register"])
            + (slot - 1) * int(cap["stride"])
            + int(cap["type_offset"])
        )
        write_raw = raw
        if cap.get("protocol") == "v2":
            current = await self._async_read_register(
                topic,
                register,
                wait=True,
                slave_addr=int(cap.get("read_slave_addr", 1)),
            )
            current = int(current or 0)
            write_raw = (current & 0xFF00) | (raw & 0x00FF)

        await self._async_write_raw_register(
            topic,
            register,
            write_raw,
            slave_addr=int(cap.get("write_slave_addr", 1)),
        )

        await asyncio.sleep(1.0)
        confirmed_register = await self._async_read_register(
            topic,
            register,
            wait=True,
            slave_addr=int(cap.get("read_slave_addr", 1)),
        )
        confirmed = confirmed_register
        if (
            confirmed_register is not None
            and cap.get("protocol") == "v2"
        ):
            confirmed = int(confirmed_register) & int(
                cap.get("type_mask", 0x00FF)
            )

        if confirmed in self._time_slot_type_map(cap).values():
            cap.setdefault("slot_type", {})[slot] = int(confirmed)
        else:
            cap.setdefault("slot_type", {})[slot] = raw

        await device.publish_updates()

    @staticmethod
    def _decode_hhmm(value: int):
        hour = (int(value) >> 8) & 0xFF
        minute = int(value) & 0xFF
        if 0 <= hour <= 23 and 0 <= minute <= 59:
            from datetime import time as dt_time
            return dt_time(hour=hour, minute=minute)
        return None

    @staticmethod
    def _encode_hhmm(value) -> int:
        return ((int(value.hour) & 0xFF) << 8) | (int(value.minute) & 0xFF)

    async def _async_refresh_time_settings(
        self, topic: str, device, cap: dict
    ) -> bool:
        if int(cap.get("working_mode", -1)) != _CUSTOMIZED_UPS_MODE:
            return False
        if int(cap.get("enabled", 0)) != 1:
            return False

        slot_values = cap.setdefault("slot_values", {})
        slot_enabled = cap.setdefault("slot_enabled", {})
        slot_type = cap.setdefault("slot_type", {})
        changed = False
        base = int(cap["base_register"])
        stride = int(cap["stride"])
        read_slave = int(cap.get("read_slave_addr", 1))

        for slot in range(1, _TIME_SETTINGS_SLOTS + 1):
            slot_base = base + (slot - 1) * stride

            enabled_raw = await self._async_read_register(
                topic,
                slot_base + int(cap["enabled_offset"]),
                wait=True,
                slave_addr=read_slave,
            )
            type_register_raw = await self._async_read_register(
                topic,
                slot_base + int(cap["type_offset"]),
                wait=True,
                slave_addr=read_slave,
            )
            if (
                cap.get("protocol") != "v2"
                and enabled_raw in (0, 1)
            ):
                enabled_value = bool(enabled_raw)
                if slot_enabled.get(slot) != enabled_value:
                    slot_enabled[slot] = enabled_value
                    changed = True

            type_raw = type_register_raw
            if (
                type_register_raw is not None
                and cap.get("protocol") == "v2"
            ):
                type_raw = int(type_register_raw) & int(
                    cap.get("type_mask", 0x00FF)
                )

            if type_raw in self._time_slot_type_map(cap).values():
                if slot_type.get(slot) != int(type_raw):
                    slot_type[slot] = int(type_raw)
                    changed = True
            elif type_raw is not None:
                serial = getattr(device, "device_id", None) or getattr(
                    device, "sn", None
                )
                _LOGGER.warning(
                    "BLUETTI IoT unknown Time Settings Type: "
                    "serial=%s slot=%s raw=%s register_raw=%s topic=%s",
                    serial or "unknown",
                    slot,
                    type_raw,
                    type_register_raw,
                    topic,
                )

            for endpoint, offset in (
                ("start", int(cap["start_offset"])),
                ("end", int(cap["end_offset"])),
            ):
                raw = await self._async_read_register(
                    topic,
                    slot_base + offset,
                    wait=True,
                    slave_addr=read_slave,
                )
                if raw is None:
                    continue
                value = self._decode_hhmm(raw)
                if value is None:
                    continue
                key = (slot, endpoint)
                if slot_values.get(key) != value:
                    slot_values[key] = value
                    changed = True

        if changed:
            await device.publish_updates()
        return changed

    async def async_write_time_setting(
        self, device, slot: int, endpoint: str, value
    ) -> None:
        if not 1 <= int(slot) <= _TIME_SETTINGS_SLOTS:
            raise ValueError("Time Setting slot must be between 1 and 6")
        if endpoint not in ("start", "end"):
            raise ValueError("Time Setting endpoint must be start or end")
        if not self.time_settings_available(device):
            raise RuntimeError(
                "Time Settings are available only when Working mode is "
                "Customized UPS and Time of Use is enabled"
            )

        topic = self._topic_for_device(device)
        if topic is None:
            raise RuntimeError("No BLUETTI IoT topic is available for this device")

        cap = self._capabilities_for_device(device)["time_control"]
        self._validate_time_slots(
            cap, candidate=(int(slot), endpoint, value)
        )
        register = (
            int(cap["base_register"])
            + (int(slot) - 1) * int(cap["stride"])
            + int(cap[f"{endpoint}_offset"])
        )
        raw = self._encode_hhmm(value)

        await self._async_write_raw_register(
            topic,
            register,
            raw,
            slave_addr=int(cap.get("write_slave_addr", 1)),
        )
        await asyncio.sleep(1.0)

        confirmed = await self._async_read_register(
            topic,
            register,
            wait=True,
            slave_addr=int(cap.get("read_slave_addr", 1)),
        )
        decoded = self._decode_hhmm(confirmed) if confirmed is not None else value
        cap.setdefault("slot_values", {})[(int(slot), endpoint)] = (
            decoded if decoded is not None else value
        )
        if (
            cap["slot_values"].get((int(slot), "start")) is not None
            and cap["slot_values"].get((int(slot), "end")) is not None
        ):
            cap.setdefault("slot_enabled", {})[int(slot)] = True
        await device.publish_updates()

    async def async_write_control(self, device, control: str, value: int) -> None:
        if not self.connected or self._mqtt is None:
            raise RuntimeError("BLUETTI IoT MQTT is not connected")

        topic = self._topic_for_device(device)
        if topic is None:
            raise RuntimeError("No BLUETTI IoT topic is available for this device")

        if control == "time_of_use":
            time_cap = self._capabilities_for_device(device).get("time_control")
            capability = (
                {
                    **time_cap,
                    "register": time_cap["enable_register"],
                }
                if time_cap
                else None
            )
        else:
            if control == "time_of_use":
                time_cap = self._capabilities_for_device(device).get(
                    "time_control"
                )
                capability = (
                    {
                        **time_cap,
                        "register": time_cap["enable_register"],
                    }
                    if time_cap
                    else None
                )
            else:
                capability = self._capabilities_for_device(device).get(control)
        if capability is None:
            _LOGGER.debug(
                "BLUETTI IoT capability missing before write sn=%s "
                "topic=%s control=%s; retrying discovery",
                getattr(device, "sn", ""),
                topic,
                control,
            )
            await self._async_discover_topic_capabilities(topic, device)
            capability = self._capabilities_for_device(device).get(control)

        if capability is None:
            raise RuntimeError(
                f"BLUETTI IoT control {control!r} is not supported"
            )

        register = int(capability["register"])
        read_slave_addr = int(capability.get("read_slave_addr", 1))
        write_slave_addr = int(capability.get("write_slave_addr", 1))
        value_scale = float(capability.get("value_scale", 1))
        engineering_value = float(value)

        if control == "grid_charge":
            if engineering_value not in (0, 1):
                raise ValueError("Charging Switch accepts only 0 or 1")
            fn_code = "IotGridCharge"
        elif control == "time_of_use":
            if engineering_value not in (0, 1):
                raise ValueError("Time of Use accepts only 0 or 1")
            if not self.time_of_use_available(device):
                raise RuntimeError(
                    "Time of Use can be changed only when Working mode is "
                    "Customized UPS"
                )
            fn_code = "IotTimeOfUse"
        elif control == "grid_max_current":
            minimum = float(capability.get("min", 1))
            maximum = float(capability.get("max", 10))
            if not minimum <= engineering_value <= maximum:
                raise ValueError(
                    "Grid input current must be between "
                    f"{minimum:g} and {maximum:g} A"
                )
            fn_code = "IotGridMaxCurrent"
        else:
            raise ValueError(f"Unsupported BLUETTI IoT control {control!r}")

        raw_value = int(round(engineering_value * value_scale))

        # V2 settings are written to slave 0. In Modbus semantics address 0 is
        # broadcast and must not be expected to echo a write response.
        await self._async_write_raw_register(
            topic,
            register,
            raw_value,
            slave_addr=write_slave_addr,
        )

        # Update optimistically after a successful MQTT publish. A normal-slave
        # read-back below will correct the state if the device rejected it.
        await device.async_iot_state_update(
            fn_code,
            f"{engineering_value:g}",
        )

        await asyncio.sleep(1.5)
        confirmed_raw = await self._async_read_register(
            topic,
            register,
            wait=True,
            slave_addr=read_slave_addr,
        )
        if confirmed_raw is not None:
            confirmed = confirmed_raw / value_scale
            await device.async_iot_state_update(
                fn_code,
                f"{confirmed:g}",
            )
            if control == "time_of_use":
                time_cap = self._capabilities_for_device(device).get(
                    "time_control"
                )
                if time_cap is not None:
                    time_cap["enabled"] = int(round(confirmed))

    async def _async_write_raw_register(
        self,
        topic: str,
        register: int,
        value: int,
        *,
        slave_addr: int = 1,
    ) -> None:
        if not self.connected or self._mqtt is None:
            raise RuntimeError("BLUETTI IoT MQTT is not connected")

        payload = self._build_write_payload(
            register,
            int(value),
            slave_addr=slave_addr,
        )
        info = self._mqtt.publish(f"SUB/{topic}", payload, qos=0, retain=False)
        if getattr(info, "rc", 0) != mqtt.MQTT_ERR_SUCCESS:
            raise RuntimeError(f"MQTT publish failed with rc={info.rc}")

    async def _async_probe_register(self, topic: str, register: int) -> int | None:
        return await self._async_read_register(topic, register, wait=True)

    async def _async_discover_capabilities(self) -> None:
        """Discover register capabilities without branching on product model."""
        results = await asyncio.gather(
            *(
                self._async_discover_topic_capabilities(topic, device)
                for topic, device in list(self._devices.items())
            ),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, Exception):
                _LOGGER.debug(
                    "BLUETTI IoT capability discovery failed",
                    exc_info=(type(result), result, result.__traceback__),
                )

    async def _async_discover_topic_capabilities(self, topic: str, device) -> None:
        """Discover controls with strict classic/V2 separation."""
        discovered: dict[str, dict] = {}
        protocol = "unknown"
        serial = str(
            getattr(device, "sn", "")
            or getattr(device, "device_id", "")
            or "unknown"
        )
        _LOGGER.warning(
            "BLUETTI IoT capability discovery begin serial=%s topic=%s model=%s",
            serial,
            topic,
            getattr(device, "model", None),
        )

        # AC500/AC300-style classic detection. These registers and controls
        # have already been hardware-validated on AC500.
        ac_output = await self._async_probe_register(topic, 3007)
        dc_output = await self._async_probe_register(topic, 3008)
        classic_signature = ac_output in (0, 1) and dc_output in (0, 1)

        classic_charge = None
        classic_current = None
        if classic_signature:
            classic_charge = await self._async_probe_register(
                topic, _GRID_CHARGE_REGISTER
            )
            classic_current = await self._async_probe_register(
                topic, _GRID_MAX_CURRENT_REGISTER
            )

        # Probe independent classic register groups. A value of 0 is valid
        # for switches; protocol detection must never depend on Grid Charge
        # being ON.
        classic_working_mode = await self._async_probe_register(
            topic, _CLASSIC_WORKING_MODE_REGISTER
        )
        classic_time_of_use = await self._async_probe_register(
            topic, _CLASSIC_TIME_OF_USE_REGISTER
        )

        classic_controls_valid = (
            ac_output in (0, 1)
            and dc_output in (0, 1)
            and classic_charge in (0, 1)
        )
        classic_schedule_valid = (
            classic_working_mode is not None
            and 1 <= classic_working_mode <= 16
            and classic_time_of_use in (0, 1)
        )
        classic_current_valid = (
            classic_current is not None
            and 1 <= classic_current <= 100
        )

        # Require consistency across three independent classic areas. This
        # distinguishes a real classic device from a V2 device that happens
        # to return zero from unrelated 3xxx registers.
        classic_strong = (
            classic_controls_valid
            and classic_schedule_valid
            and classic_current_valid
        )
        classic_confirmed = classic_strong

        _LOGGER.warning(
            "BLUETTI IoT classic probe serial=%s topic=%s "
            "mode3001=%s ac3007=%s dc3008=%s charge3011=%s "
            "tou3013=%s current3019=%s controls_valid=%s "
            "schedule_valid=%s current_valid=%s confirmed=%s",
            serial,
            topic,
            classic_working_mode,
            ac_output,
            dc_output,
            classic_charge,
            classic_time_of_use,
            classic_current,
            classic_controls_valid,
            classic_schedule_valid,
            classic_current_valid,
            classic_confirmed,
        )

        v2_ac = await self._async_probe_register(
            topic, _V2_AC_SWITCH_REGISTER
        )
        v2_dc = await self._async_probe_register(
            topic, _V2_DC_SWITCH_REGISTER
        )
        v2_charge_base = await self._async_read_register(
            topic,
            _V2_GRID_CHARGE_BASE_REGISTER,
            wait=True,
            slave_addr=1,
        )
        v2_charge_adv = await self._async_read_register(
            topic,
            _V2_GRID_CHARGE_REGISTER,
            wait=True,
            slave_addr=1,
        )
        v2_current = await self._async_read_register(
            topic,
            _V2_GRID_MAX_CURRENT_REGISTER,
            wait=True,
            slave_addr=0,
        )

        v2_signature = (
            v2_ac in (0, 1)
            or v2_dc in (0, 1)
            or v2_charge_base in (0, 1)
            or v2_charge_adv in (0, 1)
            or (
                v2_current is not None
                and 1 <= v2_current <= 200
            )
        )

        _LOGGER.warning(
            "BLUETTI IoT V2 probe serial=%s topic=%s "
            "ac2011=%s dc2012=%s charge2008=%s charge2207=%s "
            "current2214=%s signature=%s",
            serial,
            topic,
            v2_ac,
            v2_dc,
            v2_charge_base,
            v2_charge_adv,
            v2_current,
            v2_signature,
        )


        if v2_signature and not classic_strong:
            _LOGGER.warning(
                "BLUETTI IoT protocol selection serial=%s topic=%s "
                "selected=v2 classic_confirmed=%s v2_signature=%s",
                serial,
                topic,
                classic_confirmed,
                v2_signature,
            )
            protocol = "v2"

            if v2_charge_base in (0, 1):
                charge_register = _V2_GRID_CHARGE_BASE_REGISTER
                charge_value = v2_charge_base
            elif v2_charge_adv in (0, 1):
                charge_register = _V2_GRID_CHARGE_REGISTER
                charge_value = v2_charge_adv
            else:
                charge_register = None
                charge_value = None

            if charge_register is not None:
                discovered["grid_charge"] = {
                    "register": charge_register,
                    "read_slave_addr": 1,
                    "write_slave_addr": 0,
                    "value_scale": 1,
                    "protocol": "v2",
                }
                await device.async_iot_state_update(
                    "IotGridCharge", charge_value
                )

            if v2_current is not None and 1 <= v2_current <= 200:
                current_amps = float(v2_current)
                rated_current = await self._async_read_register(
                    topic,
                    1167,
                    wait=True,
                    slave_addr=1,
                )
                max_amps = (
                    float(rated_current)
                    if rated_current is not None
                    and current_amps <= rated_current <= 200
                    else max(10.0, current_amps)
                )

                discovered["grid_max_current"] = {
                    "register": _V2_GRID_MAX_CURRENT_REGISTER,
                    "read_slave_addr": 0,
                    "write_slave_addr": 0,
                    "value_scale": 1,
                    "min": 1,
                    "max": max_amps,
                    "protocol": "v2",
                }
                await device.async_iot_state_update(
                    "IotGridMaxCurrent",
                    f"{current_amps:g}",
                )

            v2_working_mode = await self._async_read_register(
                topic,
                _V2_WORKING_MODE_REGISTER,
                wait=True,
                slave_addr=1,
            )
            v2_time_of_use = await self._async_read_register(
                topic,
                _V2_TIME_OF_USE_REGISTER,
                wait=True,
                slave_addr=1,
            )
            if (
                v2_working_mode is not None
                and 1 <= v2_working_mode <= 16
                and v2_time_of_use in (0, 1)
            ):
                discovered["time_control"] = {
                    "working_mode_register": _V2_WORKING_MODE_REGISTER,
                    "enable_register": _V2_TIME_OF_USE_REGISTER,
                    "base_register": _V2_TIME_SETTINGS_BASE,
                    # APK ProtocolParse.parseWorkingTime uses 6 bytes per
                    # entry: metadata/status, Start HH/MM, End HH/MM.
                    # Six bytes are exactly three Modbus registers.
                    "stride": 3,
                    "enabled_offset": 0,
                    "type_offset": 0,
                    "type_mask": 0x00FF,
                    "start_offset": 1,
                    "end_offset": 2,
                    "read_slave_addr": 1,
                    "write_slave_addr": 0,
                    "value_scale": 1,
                    "working_mode": int(v2_working_mode),
                    "enabled": int(v2_time_of_use),
                    "slot_values": {},
                    "slot_enabled": {},
                    "slot_type": {},
                    "protocol": "v2",
                }
                await device.async_iot_state_update(
                    "IotTimeOfUse", v2_time_of_use
                )
                if (
                    v2_working_mode == _CUSTOMIZED_UPS_MODE
                    and v2_time_of_use == 1
                ):
                    await self._async_refresh_time_settings(
                        topic, device, discovered["time_control"]
                    )

            # APK 3.1.3 ProtocolParserV2.parsePackMainInfo() and
            # DeviceBatteryPackListActivity.handleForSingleDevice():
            #   6001 low byte = packCnts
            #   6002          = packOnline bitmap
            #   6003          = aggregate pack voltage
            #   6005 low byte = aggregate SOC
            # Android builds the V2 pack list from packCnts + packOnline.
            pack_count_raw = await self._async_read_register(
                topic, 6001, wait=True, slave_addr=1
            )
            pack_online_raw = await self._async_read_register(
                topic, 6002, wait=True, slave_addr=1
            )
            pack_count = (
                int(pack_count_raw) & 0xFF
                if pack_count_raw is not None
                else 0
            )
            if not 0 <= pack_count <= _PACK_COUNT_MAX:
                pack_count = 0
            online_mask = int(pack_online_raw or 0) & 0xFFFF
            detected_v2_packs = tuple(
                index + 1
                for index in range(pack_count)
                if online_mask & (1 << index)
            )
            discovered["battery_v2"] = {
                "max_count": len(detected_v2_packs),
                "installed_count": pack_count,
                "detected_packs": detected_v2_packs,
                "online_mask": online_mask,
                "protocol": "v2",
                "aggregate_voltage_register": 6003,
                "aggregate_voltage_divisor": 100,
                "aggregate_soc_register": 6005,
            }

            # For exactly one online pack, aggregate PACK_MAIN_INFO is also
            # that pack's telemetry. /100 V is physically confirmed by the
            # PACK_SUB cell voltages and matches APK parsePackItemInfo().
            if len(detected_v2_packs) == 1:
                raw_voltage = await self._async_read_register(
                    topic, 6003, wait=True, slave_addr=1
                )
                raw_soc = await self._async_read_register(
                    topic, 6005, wait=True, slave_addr=1
                )
                if raw_voltage is not None and raw_soc is not None:
                    voltage = float(raw_voltage) / 100.0
                    soc = int(raw_soc) & 0xFF
                    if 10.0 <= voltage <= 100.0 and 0 <= soc <= 100:
                        pack = detected_v2_packs[0]
                        await device.async_iot_state_update(
                            f"IotBatteryPack{pack}Voltage", f"{voltage:.2f}"
                        )
                        await device.async_iot_state_update(
                            f"IotBatteryPack{pack}Level", soc
                        )


        elif classic_confirmed:
            _LOGGER.warning(
                "BLUETTI IoT protocol selection serial=%s topic=%s "
                "selected=classic classic_confirmed=%s v2_signature=%s",
                serial,
                topic,
                classic_confirmed,
                v2_signature,
            )
            protocol = "classic"

            if classic_charge in (0, 1):
                discovered["grid_charge"] = {
                    "register": _GRID_CHARGE_REGISTER,
                    "read_slave_addr": 1,
                    "write_slave_addr": 1,
                    "value_scale": 1,
                    "protocol": "classic",
                }
                await device.async_iot_state_update(
                    "IotGridCharge", classic_charge
                )

            if classic_current is not None and 1 <= classic_current <= 100:
                discovered["grid_max_current"] = {
                    "register": _GRID_MAX_CURRENT_REGISTER,
                    "read_slave_addr": 1,
                    "write_slave_addr": 1,
                    "value_scale": 1,
                    "min": 1,
                    "max": 10,
                    "protocol": "classic",
                }
                await device.async_iot_state_update(
                    "IotGridMaxCurrent", classic_current
                )

            working_mode = classic_working_mode
            time_of_use = classic_time_of_use
            if (
                working_mode is not None
                and 1 <= working_mode <= 16
                and time_of_use in (0, 1)
            ):
                discovered["time_control"] = {
                    "working_mode_register": _CLASSIC_WORKING_MODE_REGISTER,
                    "enable_register": _CLASSIC_TIME_OF_USE_REGISTER,
                    "base_register": _CLASSIC_TIME_SETTINGS_BASE,
                    "stride": 3,
                    # Classic slot is considered enabled from non-empty
                    # start/end values. Type is stored explicitly in the first
                    # register of the 3-register slot record.
                    "enabled_offset": 0,
                    "type_offset": 0,
                    "start_offset": 1,
                    "end_offset": 2,
                    "read_slave_addr": 1,
                    "write_slave_addr": 1,
                    "value_scale": 1,
                    "working_mode": int(working_mode),
                    "enabled": int(time_of_use),
                    "slot_values": {},
                    "slot_enabled": {},
                    "slot_type": {},
                    "protocol": "classic",
                }
                await device.async_iot_state_update(
                    "IotTimeOfUse", time_of_use
                )
                if (
                    working_mode == _CUSTOMIZED_UPS_MODE
                    and time_of_use == 1
                ):
                    await self._async_refresh_time_settings(
                        topic, device, discovered["time_control"]
                    )

            # Register 91 is only the maximum number of packs supported by
            # the classic protocol/model. Determine the actually connected
            # packs by selecting them one by one through register 3006.
            pack_max = await self._async_probe_register(
                topic, _PACK_COUNT_REGISTER
            )
            if pack_max is not None and 1 <= pack_max <= _PACK_COUNT_MAX:
                detected_packs: list[int] = []
                detected_layout = None

                for pack in range(1, int(pack_max) + 1):
                    pack_detected = False

                    # AC500 needs a substantial delay after changing the pack
                    # selector. Retry once so a transient MQTT/read timeout
                    # does not make a real battery disappear.
                    for attempt in range(2):
                        await self._async_write_raw_register(
                            topic,
                            _PACK_SELECTOR_REGISTER,
                            pack,
                        )
                        await asyncio.sleep(10.0)

                        selected = await self._async_probe_register(
                            topic,
                            _PACK_NUMBER_REGISTER,
                        )
                        if selected != pack:
                            continue

                        layouts = (
                            (detected_layout,)
                            if detected_layout is not None
                            else _PACK_LAYOUTS
                        )
                        for layout in layouts:
                            if layout is None:
                                continue
                            vr, sr, divisor = layout
                            raw_voltage = await self._async_probe_register(
                                topic, vr
                            )
                            soc = await self._async_probe_register(topic, sr)
                            if raw_voltage is None or soc is None:
                                continue

                            voltage = raw_voltage / divisor
                            if 10 <= voltage <= 100 and 0 <= soc <= 100:
                                detected_layout = layout
                                detected_packs.append(pack)
                                await device.async_iot_state_update(
                                    f"IotBatteryPack{pack}Voltage",
                                    f"{voltage:.2f}",
                                )
                                await device.async_iot_state_update(
                                    f"IotBatteryPack{pack}Level",
                                    soc,
                                )
                                pack_detected = True
                                break

                        if pack_detected:
                            break

                    # Expansion packs on AC500 are numbered contiguously.
                    # Once a pack after the detected sequence is absent, stop
                    # instead of manufacturing higher-numbered entities.
                    if not pack_detected and detected_packs:
                        break

                if detected_packs and detected_layout is not None:
                    vr, sr, divisor = detected_layout
                    discovered["battery"] = {
                        "max_count": len(detected_packs),
                        "detected_packs": tuple(detected_packs),
                        "selector_register": _PACK_SELECTOR_REGISTER,
                        "selected_register": _PACK_NUMBER_REGISTER,
                        "voltage_register": vr,
                        "voltage_divisor": divisor,
                        "soc_register": sr,
                        "protocol": "classic",
                        "protocol_max_count": int(pack_max),
                    }

        # Never erase a previously discovered capability because of a transient
        # timeout or partial read.
        old_caps = self._capabilities_by_sn.get(str(device.sn), {})
        merged = dict(old_caps)
        merged.update(discovered)
        self._capabilities[topic] = merged
        self._capabilities_by_sn[str(device.sn)] = merged

        _LOGGER.warning(
            "BLUETTI IoT capability discovery end serial=%s topic=%s "
            "protocol=%s capabilities=%s battery_max=%s",
            serial,
            topic,
            protocol,
            sorted(merged.keys()),
            (
                len(merged.get("battery", {}).get("detected_packs", ()))
                or merged.get("battery", {}).get("max_count")
                or merged.get("battery_v2", {}).get("max_count")
                or 0
            ),
        )

    async def _poll_loop(self) -> None:
        while not self._stopping:
            if self.connected:
                for topic, device in list(self._devices.items()):
                    caps = self._capabilities_by_sn.get(str(device.sn), {})
                    try:
                        charge = caps.get("grid_charge")
                        if charge:
                            value = await self._async_read_register(
                                topic,
                                charge["register"],
                                wait=True,
                                slave_addr=int(
                                    charge.get("read_slave_addr", 1)
                                ),
                            )
                            if value in (0, 1):
                                await device.async_iot_state_update(
                                    "IotGridCharge", value
                                )

                        current = caps.get("grid_max_current")
                        if current:
                            value = await self._async_read_register(
                                topic,
                                current["register"],
                                wait=True,
                                slave_addr=int(
                                    current.get("read_slave_addr", 1)
                                ),
                            )
                            if value is not None:
                                scale = float(current.get("value_scale", 1))
                                await device.async_iot_state_update(
                                    "IotGridMaxCurrent",
                                    f"{value / scale:g}",
                                )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        _LOGGER.debug(
                            "BLUETTI IoT control/sensor polling failed topic=%s",
                            topic,
                            exc_info=True,
                        )
            await asyncio.sleep(30)

    async def _time_poll_loop(self) -> None:
        await asyncio.sleep(15)
        while not self._stopping:
            if self.connected:
                for topic, device in list(self._devices.items()):
                    cap = self._capabilities_by_sn.get(
                        str(device.sn), {}
                    ).get("time_control")
                    if not cap:
                        continue
                    try:
                        mode = await self._async_read_register(
                            topic,
                            int(cap["working_mode_register"]),
                            wait=True,
                            slave_addr=int(cap.get("read_slave_addr", 1)),
                        )
                        enabled = await self._async_read_register(
                            topic,
                            int(cap["enable_register"]),
                            wait=True,
                            slave_addr=int(cap.get("read_slave_addr", 1)),
                        )
                        changed = False
                        if mode is not None and 1 <= mode <= 16:
                            if int(cap.get("working_mode", -1)) != int(mode):
                                cap["working_mode"] = int(mode)
                                changed = True
                        if enabled in (0, 1):
                            if int(cap.get("enabled", -1)) != int(enabled):
                                cap["enabled"] = int(enabled)
                                changed = True
                            await device.async_iot_state_update(
                                "IotTimeOfUse", int(enabled)
                            )

                        if (
                            int(cap.get("working_mode", -1))
                            == _CUSTOMIZED_UPS_MODE
                            and int(cap.get("enabled", 0)) == 1
                        ):
                            await self._async_refresh_time_settings(
                                topic, device, cap
                            )
                        elif changed:
                            await device.publish_updates()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        _LOGGER.debug(
                            "BLUETTI IoT Time Settings polling failed "
                            "topic=%s",
                            topic,
                            exc_info=True,
                        )
            await asyncio.sleep(300)

    async def _battery_poll_loop(self) -> None:
        await asyncio.sleep(3)
        while not self._stopping:
            if self.connected:
                for topic, device in list(self._devices.items()):
                    device_caps = self._capabilities_by_sn.get(
                        str(device.sn), {}
                    )
                    battery_v2 = device_caps.get("battery_v2")
                    if battery_v2:
                        detected_v2 = tuple(
                            battery_v2.get("detected_packs", ())
                        )
                        if len(detected_v2) == 1:
                            try:
                                raw_voltage = await self._async_read_register(
                                    topic, 6003, wait=True, slave_addr=1
                                )
                                raw_soc = await self._async_read_register(
                                    topic, 6005, wait=True, slave_addr=1
                                )
                                if raw_voltage is not None and raw_soc is not None:
                                    voltage = float(raw_voltage) / 100.0
                                    soc = int(raw_soc) & 0xFF
                                    if (
                                        10.0 <= voltage <= 100.0
                                        and 0 <= soc <= 100
                                    ):
                                        pack = int(detected_v2[0])
                                        await device.async_iot_state_update(
                                            f"IotBatteryPack{pack}Voltage",
                                            f"{voltage:.2f}",
                                        )
                                        await device.async_iot_state_update(
                                            f"IotBatteryPack{pack}Level",
                                            soc,
                                        )
                            except asyncio.CancelledError:
                                raise
                            except Exception:
                                _LOGGER.debug(
                                    "BLUETTI IoT V2 battery polling failed "
                                    "topic=%s",
                                    topic,
                                    exc_info=True,
                                )

                    battery = device_caps.get("battery")
                    if not battery:
                        continue

                    packs = battery.get("detected_packs") or range(
                        1, int(battery["max_count"]) + 1
                    )
                    for pack in packs:
                        if self._stopping or not self.connected:
                            break

                        updated = False
                        try:
                            # AC500 pack selection is slow. Use the same
                            # settling time as capability discovery and retry
                            # once before considering this polling cycle lost.
                            for attempt in range(2):
                                await self._async_write_raw_register(
                                    topic,
                                    battery["selector_register"],
                                    pack,
                                )
                                await asyncio.sleep(10.0)

                                selected = await self._async_read_register(
                                    topic,
                                    battery["selected_register"],
                                    wait=True,
                                )
                                if selected != pack:
                                    _LOGGER.debug(
                                        "BLUETTI IoT battery selector not "
                                        "settled topic=%s pack=%s "
                                        "selected=%s attempt=%s",
                                        topic,
                                        pack,
                                        selected,
                                        attempt + 1,
                                    )
                                    continue

                                layouts = []
                                if (
                                    battery.get("voltage_register") is not None
                                    and battery.get("soc_register") is not None
                                    and battery.get("voltage_divisor") is not None
                                ):
                                    layouts.append(
                                        (
                                            battery["voltage_register"],
                                            battery["soc_register"],
                                            battery["voltage_divisor"],
                                        )
                                    )

                                # Even when a layout was previously detected,
                                # retain the alternatives as fallback in case
                                # the first reads were associated with stale
                                # telemetry during startup.
                                for layout in _PACK_LAYOUTS:
                                    if layout not in layouts:
                                        layouts.append(layout)

                                for vr, sr, divisor in layouts:
                                    raw_voltage = await self._async_read_register(
                                        topic, vr, wait=True
                                    )
                                    soc = await self._async_read_register(
                                        topic, sr, wait=True
                                    )
                                    if raw_voltage is None or soc is None:
                                        continue

                                    voltage = raw_voltage / divisor
                                    if not (
                                        10 <= voltage <= 100
                                        and 0 <= soc <= 100
                                    ):
                                        continue

                                    battery["voltage_register"] = vr
                                    battery["soc_register"] = sr
                                    battery["voltage_divisor"] = divisor

                                    await device.async_iot_state_update(
                                        f"IotBatteryPack{pack}Voltage",
                                        f"{voltage:.2f}",
                                    )
                                    await device.async_iot_state_update(
                                        f"IotBatteryPack{pack}Level",
                                        soc,
                                    )
                                    updated = True
                                    break

                                if updated:
                                    break

                            if not updated:
                                # Do not clear a previously valid battery state
                                # because of a transient selector/read timeout.
                                # A disconnected pack will remain stale until a
                                # later successful poll or integration reload.
                                _LOGGER.debug(
                                    "BLUETTI IoT battery poll produced no "
                                    "validated data topic=%s pack=%s",
                                    topic,
                                    pack,
                                )
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            # Same policy: transport/parser errors during one
                            # cycle must not erase a previously validated pack.
                            _LOGGER.debug(
                                "BLUETTI IoT battery pack polling failed "
                                "topic=%s pack=%s",
                                topic,
                                pack,
                                exc_info=True,
                            )
            await asyncio.sleep(300)

    async def _async_read_register(
        self,
        topic: str,
        register: int,
        *,
        pack: int | None = None,
        wait: bool = False,
        slave_addr: int = 1,
    ) -> int | None:
        if not self.connected or self._mqtt is None:
            return None

        future = self._hass.loop.create_future() if wait else None
        pending_entry = (register, pack, future)

        payload = self._build_read_payload(
            register,
            slave_addr=slave_addr,
        )
        info = self._mqtt.publish(f"SUB/{topic}", payload, qos=0, retain=False)
        rc = getattr(info, "rc", None)
        if rc != mqtt.MQTT_ERR_SUCCESS:
            if future is not None and not future.done():
                future.cancel()
            return None

        queue = self._pending_reads.setdefault(topic, [])
        queue.append(pending_entry)
        if len(queue) > 16:
            dropped = queue.pop(0)
            dropped_future = dropped[2]
            if dropped_future is not None and not dropped_future.done():
                self._hass.loop.call_soon_threadsafe(dropped_future.cancel)

        if future is None:
            return None

        try:
            async with asyncio.timeout(3):
                return await future
        except TimeoutError:
            queue = self._pending_reads.get(topic, [])
            try:
                queue.remove(pending_entry)
            except ValueError:
                pass
            return None

    def _start_mqtt_blocking(
        self,
        ssl_context: ssl.SSLContext,
        server_uri: str,
        username: str,
        password: str,
        protocol,
    ) -> None:
        parsed = urlparse(server_uri if "://" in server_uri else f"ssl://{server_uri}")
        host = parsed.hostname or "iot.bluettipower.com"
        port = parsed.port or 18760

        # Exact Android 3.1.3 ConnectManager.mqttConnect() bytecode:
        #   MD5.getMD5Str(
        #       "BLUETTI_ANDROID&"
        #       + UUID.randomUUID()
        #       + "&"
        #       + System.currentTimeMillis()
        #   )
        # The broker expects a fresh unique client id; do not use the unrelated
        # literal "clientId-bluetticloud" found elsewhere in the APK.
        client_id = hashlib.md5(
            (
                f"BLUETTI_ANDROID&{uuid.uuid4()}&"
                f"{int(time.time() * 1000)}"
            ).encode("utf-8")
        ).hexdigest()

        try:
            client = mqtt.Client(
                mqtt.CallbackAPIVersion.VERSION2,
                client_id=client_id,
                protocol=protocol,
            )
        except (AttributeError, TypeError):
            client = mqtt.Client(client_id=client_id, protocol=mqtt.MQTTv311)

        client.username_pw_set(username, password)
        client.tls_set_context(ssl_context)
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message

        self._mqtt = client

        # Match Android's MqttConnectOptions connection timeout where the
        # Python paho-mqtt version exposes it. This bounds the synchronous
        # socket/TLS connect performed inside Home Assistant's executor.
        try:
            client.connect_timeout = 10
        except Exception:
            pass

        _LOGGER.debug(
            "BLUETTI IoT MQTT connect() begin host=%s port=%s protocol=%s "
            "token_parts=%s",
            host,
            port,
            "3.1" if protocol == mqtt.MQTTv31 else "3.1.1",
            len(self._token.split(".")),
        )
        rc = client.connect(host, port, keepalive=20)
        _LOGGER.debug(
            "BLUETTI IoT MQTT connect() returned rc=%s protocol=%s",
            rc,
            "3.1" if protocol == mqtt.MQTTv31 else "3.1.1",
        )
        client.loop_start()
        _LOGGER.debug(
            "BLUETTI IoT MQTT network loop started protocol=%s",
            "3.1" if protocol == mqtt.MQTTv31 else "3.1.1",
        )

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        rc = getattr(reason_code, "value", reason_code)
        if int(rc) != 0:
            _LOGGER.error("BLUETTI IoT MQTT connection rejected rc=%s", rc)
            return

        self.connected = True
        subscriptions = []
        for topic in self._devices:
            result, mid = client.subscribe(f"PUB/{topic}", qos=0)
            subscriptions.append((f"PUB/{topic}", result, mid))

        self._hass.loop.call_soon_threadsafe(self._connected_event.set)
        _LOGGER.debug(
            "BLUETTI IoT MQTT CONNECTED subscriptions=%s",
            subscriptions,
        )

    def _on_disconnect(
        self, client, userdata, disconnect_flags=None, reason_code=0, properties=None
    ):
        self.connected = False
        _LOGGER.debug("BLUETTI IoT MQTT disconnected reason=%s", reason_code)

    def _on_message(self, client, userdata, msg):
        try:
            topic = str(msg.topic)
            raw_payload = bytes(msg.payload)
            _LOGGER.debug(
                "BLUETTI IoT RX topic=%s bytes=%s",
                topic,
                len(raw_payload),
            )
            if not topic.startswith("PUB/"):
                return
            device_topic = topic[4:]
            device = self._devices.get(device_topic)
            if device is None:
                return

            parsed = self._parse_iot_payload(raw_payload)
            if parsed is None:
                # Unsolicited multi-register telemetry is expected on the
                # device PUB topic and is intentionally ignored here.
                return

            register, value = parsed

            # Function 0x03 responses from the BLUETTI IoT bridge carry only
            # the returned Modbus value; unlike function 0x06 they do not echo
            # the requested register. _parse_iot_payload returns register=None
            # for these frames, so associate the response with the oldest
            # pending read for this exact device topic.
            pack = None
            waiter = None
            if register is None:
                pending = self._pending_reads.get(device_topic, [])
                if not pending:
                    return
                register, pack, waiter = pending.pop(0)

            if waiter is not None:
                self._hass.loop.call_soon_threadsafe(
                    lambda f=waiter, v=value: (
                        None if f.done() else f.set_result(v)
                    )
                )
        except Exception:
            _LOGGER.exception("Unable to parse BLUETTI IoT MQTT response")

    @staticmethod
    def _crc16_modbus(data: bytes) -> bytes:
        crc = 0xFFFF
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 1:
                    crc = (crc >> 1) ^ 0xA001
                else:
                    crc >>= 1
        return bytes((crc & 0xFF, (crc >> 8) & 0xFF))

    @classmethod
    def _modbus_read(cls, register: int, *, slave_addr: int = 1) -> bytes:
        frame = bytes(
            (
                slave_addr & 0xFF,
                0x03,
                (register >> 8) & 0xFF,
                register & 0xFF,
                0x00,
                0x01,
            )
        )
        return frame + cls._crc16_modbus(frame)

    @classmethod
    def _modbus_write(
        cls,
        register: int,
        value: int,
        *,
        slave_addr: int = 1,
    ) -> bytes:
        frame = bytes(
            (
                slave_addr & 0xFF,
                0x06,
                (register >> 8) & 0xFF,
                register & 0xFF,
                (value >> 8) & 0xFF,
                value & 0xFF,
            )
        )
        return frame + cls._crc16_modbus(frame)

    @staticmethod
    def _legacy_wrap(register: int, frame: bytes) -> bytes:
        return (
            b"\x01\xf8\x0f"
            + int(register).to_bytes(2, "big")
            + b"\x00" * 5
            + frame
        )

    @classmethod
    def _build_read_payload(
        cls,
        register: int,
        *,
        slave_addr: int = 1,
    ) -> bytes:
        return cls._legacy_wrap(
            register,
            cls._modbus_read(register, slave_addr=slave_addr),
        )

    @classmethod
    def _build_write_payload(
        cls,
        register: int,
        value: int,
        *,
        slave_addr: int = 1,
    ) -> bytes:
        return cls._legacy_wrap(
            register,
            cls._modbus_write(
                register,
                value,
                slave_addr=slave_addr,
            ),
        )

    @classmethod
    def _parse_iot_payload(cls, payload: bytes) -> tuple[int | None, int] | None:
        # App legacy payload format: 01 F8 0F + register(2B) + 5 zero bytes
        # + raw Modbus RTU response.
        marker = b"\x01\xf8\x0f"
        pos = payload.find(marker)
        if pos >= 0 and len(payload) >= pos + 15:
            frame = payload[pos + 10 :]
            value = cls._parse_modbus_value(frame)
            if value is not None:
                # Only a one-register Modbus 0x03 reply belongs to the
                # explicit 3011/3019 polling performed by this integration:
                #
                #   01 03 02 <value-hi> <value-lo> <crc-lo> <crc-hi>
                #
                # AC500 also pushes unsolicited multi-register telemetry on
                # the same PUB topic (byte-count 0x76, 0xA4, ...). Never let
                # those frames consume a pending single-register request.
                if (
                    len(frame) >= 7
                    and frame[0] in (0, 1)
                    and frame[1] == 3
                    and frame[2] == 2
                ):
                    return None, value

                if len(frame) >= 3 and frame[0] in (0, 1) and frame[1] == 3:
                    return None

                # 0x06 write replies echo register + value in the Modbus RTU
                # frame itself. Prefer that authoritative address.
                if len(frame) >= 8 and frame[0] in (0, 1) and frame[1] == 6:
                    return int.from_bytes(frame[2:4], "big"), value

                return None, value

        # Fallback for brokers/firmware that return only the Modbus frame.
        # In this form the register is available for function 0x06 writes,
        # but not for function 0x03 reads.
        for pos in range(max(0, len(payload) - 64), len(payload)):
            frame = payload[pos:]
            if len(frame) >= 8 and frame[0] in (0, 1) and frame[1] == 6:
                if cls._valid_crc(frame[:8]):
                    register = int.from_bytes(frame[2:4], "big")
                    value = int.from_bytes(frame[4:6], "big")
                    return register, value
        return None

    @classmethod
    def _parse_modbus_value(cls, frame: bytes) -> int | None:
        if len(frame) >= 7 and frame[0] in (0, 1) and frame[1] == 3 and frame[2] >= 2:
            packet = frame[: 3 + frame[2] + 2]
            if cls._valid_crc(packet):
                return int.from_bytes(frame[3:5], "big")

        if len(frame) >= 8 and frame[0] in (0, 1) and frame[1] == 6:
            packet = frame[:8]
            if cls._valid_crc(packet):
                return int.from_bytes(frame[4:6], "big")
        return None

    @classmethod
    def _valid_crc(cls, frame: bytes) -> bool:
        return len(frame) >= 4 and cls._crc16_modbus(frame[:-2]) == frame[-2:]

    async def _async_build_credentials(self):
        # Keep the two authentication domains separate.  The PKI/PFX flow was
        # proven to use the Home Assistant OAuth token successfully, while the
        # Android MQTT identity comes from LoginResult.token returned by
        # /accessToken.
        oauth_parts = self._token.split(".")
        mqtt_parts = self._mqtt_token.split(".")
        if len(oauth_parts) < 2 or not oauth_parts[0] or not oauth_parts[1]:
            _LOGGER.error(
                "The OAuth access token is not compatible with the BLUETTI "
                "PKI token format (expected at least two dot-separated parts)"
            )
            return None
        if len(mqtt_parts) < 2 or not mqtt_parts[0] or not mqtt_parts[1]:
            _LOGGER.error(
                "The mobile access token is not compatible with the BLUETTI "
                "MQTT token format (expected at least two dot-separated parts)"
            )
            return None

        oauth_tid, oauth_sid = oauth_parts[0], oauth_parts[1]
        mqtt_tid, mqtt_sid = mqtt_parts[0], mqtt_parts[1]

        _LOGGER.debug("BLUETTI IoT stage=pki-utc")
        utc_time, signature, iot_server = await self._async_fetch_utc()
        self._utc_time = utc_time

        utc_sign = self._request_sign(oauth_sid, _UTC_PATH, utc_time)
        cert_password = self._aes_decrypt_hex(signature, utc_sign)
        if not cert_password:
            raise RuntimeError("Unable to decrypt BLUETTI MQTT certificate password")

        # Android 3.1.3 BluettiUtils.getUserId() reads a locally persisted
        # "user_id". Home Assistant has no access to the app SharedPreferences,
        # so recover the same identifier from read-only account endpoints and
        # validate candidates against the real certificate endpoint.
        _LOGGER.debug("BLUETTI IoT stage=user-id-discovery")
        user_id_candidates = await self._async_discover_user_ids()
        for candidate in (oauth_tid, *user_id_candidates):
            if candidate and candidate not in user_id_candidates:
                user_id_candidates.append(candidate)

        pfx_data = None
        selected_source = None
        last_error = None

        for index, user_id in enumerate(user_id_candidates, start=1):
            try:
                pfx_time = int(
                    self._generate_pki_totp(
                        user_id,
                        self._device_id,
                        utc_time,
                    )
                )
                pfx_sign = self._request_sign(oauth_sid, _PFX_PATH, pfx_time)
                x_app_resource = self._aes_encrypt_hex(cert_password, pfx_sign)
                _LOGGER.info(
                    "BLUETTI IoT stage=pfx-download candidate=%s/%s",
                    index,
                    len(user_id_candidates),
                )
                pfx_data = await self._async_fetch_pfx(x_app_resource)
                selected_source = index
                break
            except RuntimeError as err:
                last_error = err
                _LOGGER.info(
                    "BLUETTI IoT PFX candidate %s/%s rejected",
                    index,
                    len(user_id_candidates),
                )

        if pfx_data is None:
            raise RuntimeError(
                "Unable to obtain BLUETTI IoT client certificate with any "
                f"user_id candidate: {last_error}"
            )

        _LOGGER.info(
            "BLUETTI IoT PFX user_id candidate %s accepted",
            selected_source,
        )
        _LOGGER.debug("BLUETTI IoT stage=pfx-parse")
        # PKCS#12 parsing, temporary file I/O and SSLContext.load_cert_chain()
        # are blocking operations. Run the complete TLS context construction
        # in Home Assistant's executor to avoid blocking the main event loop.
        ssl_context = await self._hass.async_add_executor_job(
            self._build_ssl_context,
            pfx_data,
            cert_password,
        )

        # Android 3.1.3 remote-device flow uses deviceRemoteSearch(deviceSn).
        # DeviceBean supplies iotSrvIp and iotConnSecret; mqttConnect() receives
        # rmtPsw="rmt:" + iotConnSecret. TOTP is only the null-rmtPsw fallback.
        remote_credentials = await self._async_discover_remote_credentials()
        mqtt_username = f"tid:{mqtt_sid}"
        # Keep the Android TOTP inputs for a just-in-time refresh immediately
        # before each MQTT CONNECT. No token component is logged.
        self._mqtt_totp_first = mqtt_sid
        self._mqtt_totp_second = mqtt_tid
        self._mqtt_totp_bootstrap_time = int(utc_time)
        self._mqtt_totp_bootstrap_monotonic = time.monotonic()

        if len(remote_credentials) == 1:
            remote_server, remote_secret = next(iter(remote_credentials))
            server = remote_server
            mqtt_password = f"rmt:{remote_secret}"
            _LOGGER.warning(
                "BLUETTI IoT MQTT auth mode=remote device_groups=1 "
                "server=%s secret_fp=%s",
                remote_server,
                hashlib.sha256(remote_secret.encode("utf-8")).hexdigest()[:12],
            )
        else:
            mqtt_password = self._generate_totp(mqtt_sid, mqtt_tid, utc_time)
            server = iot_server or _DEFAULT_IOT_SERVER
            if len(remote_credentials) > 1:
                _LOGGER.warning(
                    "BLUETTI IoT remote credentials span %s groups; retaining "
                    "TOTP fallback until per-group MQTT clients are instantiated",
                    len(remote_credentials),
                )
            else:
                _LOGGER.warning(
                    "BLUETTI IoT remote credentials unavailable; using Android "
                    "TOTP fallback"
                )

        if server == "0.0.0.0":
            server = _DEFAULT_IOT_SERVER
        if "://" not in server:
            server = f"ssl://{server}"

        return ssl_context, server, mqtt_username, mqtt_password

    async def _async_discover_remote_credentials(self) -> set[tuple[str, str]]:
        """Fetch DeviceBean remote MQTT credentials without logging secrets."""
        credentials: set[tuple[str, str]] = set()
        for sn in self._devices_by_sn:
            try:
                async with self._session.get(
                    f"{self._gateway}{_REMOTE_SEARCH_PATH}",
                    params={"deviceSn": sn},
                    headers=self._base_headers(),
                ) as response:
                    payload = await response.json(content_type=None)
                    if response.status < 200 or response.status >= 300:
                        _LOGGER.warning(
                            "BLUETTI IoT remote credential discovery HTTP %s sn=%s",
                            response.status, sn,
                        )
                        continue
            except Exception as err:
                _LOGGER.warning(
                    "BLUETTI IoT remote credential discovery failed sn=%s "
                    "type=%s message=%s",
                    sn, type(err).__name__, str(err),
                )
                continue

            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict):
                _LOGGER.warning(
                    "BLUETTI IoT remote credential discovery no DeviceBean sn=%s "
                    "msgCode=%s",
                    sn,
                    payload.get("msgCode") if isinstance(payload, dict) else None,
                )
                continue

            server = str(data.get("iotSrvIp") or "").strip()
            secret = str(data.get("iotConnSecret") or "").strip()
            if not server or not secret:
                _LOGGER.warning(
                    "BLUETTI IoT remote credential discovery incomplete sn=%s "
                    "has_server=%s has_secret=%s keys=%s",
                    sn, bool(server), bool(secret),
                    sorted(str(k) for k in data.keys()),
                )
                continue

            if "://" not in server:
                server = f"ssl://{server}"
            credentials.add((server, secret))
            _LOGGER.warning(
                "BLUETTI IoT remote credential discovered sn=%s server=%s "
                "secret_fp=%s",
                sn, server,
                hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12],
            )
        return credentials

    async def _async_get_mobile_access_token(self) -> str:
        """Obtain the Android-app LoginResult.token used by BLUETTI MQTT.

        Mirrors BLUETTI Android 3.1.3 LoginViewModel/LoginRepository:
        password=UPPER(SHA256(cleartext)), passOpen=AES-ECB(cleartext,
        MD5(UPPER(SHA256(cleartext))).upper()), encryptedpwd/openId empty,
        authType empty for a normal (non-social) login.
        """
        password_sha = hashlib.sha256(self._iot_password.encode("utf-8")).hexdigest().upper()
        aes_key = hashlib.md5(password_sha.upper().encode("utf-8")).hexdigest().upper()
        pass_open = self._aes_encrypt_hex(self._iot_password, aes_key)
        form = {
            "phoneCountry": self._iot_phone_country,
            "username": self._iot_username,
            "password": password_sha,
            "passOpen": pass_open,
            "encryptedpwd": "",
            "authType": "",
            "verifyCode": "",
            "country": self._iot_country,
        }
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Language": "en",
            "x-os": "android",
            "x-app-key": _APP_KEY,
            "x-os-ver": "3133",  # hex("13"); informational Android header
            "x-app-ver": _APP_VERSION,
            "x-device-id": self._device_id,
            "x-app-resource": "",
        }
        url = f"{_GATEWAY}/accessToken"
        async with self._session.post(url, data=form, headers=headers) as response:
            payload = await response.json(content_type=None)
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"mobile /accessToken HTTP {response.status}")

        data = payload.get("data") if isinstance(payload, dict) else None
        token = data.get("token") if isinstance(data, dict) else None
        if not token:
            code = payload.get("code") if isinstance(payload, dict) else None
            msg_code = payload.get("msgCode") if isinstance(payload, dict) else None
            message = None
            if isinstance(payload, dict):
                message = payload.get("message") or payload.get("msg") or payload.get("error")
            raise RuntimeError(
                f"mobile /accessToken rejected code={code} msgCode={msg_code} message={message}"
            )
        return str(token)

    def _base_headers(self) -> dict[str, str]:
        # Mirrors HeaderInterceptor in Android 3.1.3.
        return {
            "Authorization": self._token,
            "Content-Type": "application/json;charset=utf-8",
            "Accept-Language": "en-US",
            "x-os": "android",
            "x-app-key": _APP_KEY,
            "x-os-ver": "3135",  # ASCII hex for Android "15"
            "x-app-ver": _APP_VERSION,
            "x-device-id": self._device_id,
        }

    async def _async_fetch_utc(self) -> tuple[int, str, str | None]:
        url = f"{_GATEWAY}{_UTC_PATH}"
        async with self._session.get(url, headers=self._base_headers()) as response:
            text = await response.text()
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(
                    f"BLUETTI IoT UTC endpoint HTTP {response.status}: {text[:500]}"
                )

            try:
                data = await response.json(content_type=None)
            except Exception as err:
                raise RuntimeError(f"Invalid UTC JSON: {text[:500]}") from err

            raw_utc = data.get("data") if isinstance(data, dict) else None
            if isinstance(raw_utc, dict):
                raw_utc = (
                    raw_utc.get("utcTime")
                    or raw_utc.get("time")
                    or raw_utc.get("timestamp")
                )
            if raw_utc is None:
                raise RuntimeError(f"UTC response has no data value: {text[:500]}")

            utc_time = int(raw_utc)
            signature = response.headers.get("X-Signature")
            if not signature:
                raise RuntimeError("UTC response has no X-Signature header")

            iot_server = response.headers.get("x-iot-server")
            _LOGGER.info(
                "BLUETTI IoT PKI UTC ok expires=%s iot_server=%s",
                response.headers.get("X-Expires"),
                iot_server,
            )
            return utc_time, signature, iot_server

    async def _async_discover_user_ids(self) -> list[str]:
        """Discover the app's persisted user_id from read-only account APIs."""
        candidates: list[str] = []
        endpoints = (
            "/api/bluuc/uc/v1/basic/get",
            "/api/bluuc/uc/v1/profile",
            "/api/midpauthc/user/account/v1",
        )

        def collect_ids(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    normalized = str(key).replace("_", "").lower()
                    if normalized in {"userid", "uid"} and child not in (None, ""):
                        text = str(child)
                        if text not in candidates:
                            candidates.append(text)
                    collect_ids(child)
            elif isinstance(value, list):
                for child in value:
                    collect_ids(child)

        for path in endpoints:
            url = f"{_GATEWAY}{path}"
            for method in ("GET", "POST"):
                try:
                    async with self._session.request(
                        method,
                        url,
                        headers=self._base_headers(),
                        json=None,
                    ) as response:
                        if response.status == 405:
                            continue
                        if response.status < 200 or response.status >= 300:
                            _LOGGER.debug(
                                "BLUETTI IoT user_id discovery %s %s HTTP %s",
                                method,
                                path,
                                response.status,
                            )
                            break

                        data = await response.json(content_type=None)
                        before = len(candidates)
                        collect_ids(data)
                        if len(candidates) > before:
                            _LOGGER.info(
                                "BLUETTI IoT user_id discovered from %s %s",
                                method,
                                path,
                            )
                        break
                except Exception:
                    _LOGGER.debug(
                        "BLUETTI IoT user_id discovery failed for %s %s",
                        method,
                        path,
                        exc_info=True,
                    )
                    break

        return candidates

    async def _async_fetch_pfx(self, x_app_resource: str) -> bytes:
        headers = self._base_headers()
        headers["x-app-resource"] = x_app_resource
        url = f"{_GATEWAY}{_PFX_PATH}"

        async with self._session.post(url, headers=headers) as response:
            data = await response.read()
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(
                    f"BLUETTI IoT PFX endpoint HTTP {response.status}: "
                    f"{data[:500]!r}"
                )

            content_type = response.headers.get("Content-Type", "")
            if "json" in content_type.lower() or data.lstrip().startswith(b"{"):
                try:
                    error_data = __import__("json").loads(data.decode("utf-8"))
                    msg_code = error_data.get("msgCode")
                    message = error_data.get("message")
                except Exception:
                    msg_code = None
                    message = data[:200].decode("utf-8", errors="replace")
                raise RuntimeError(
                    "BLUETTI IoT PFX rejected certificate request "
                    f"(msgCode={msg_code}, message={message})"
                )

            _LOGGER.info("BLUETTI IoT client certificate downloaded bytes=%s", len(data))
            return data

    def _build_ssl_context(self, pfx_data: bytes, cert_password: str) -> ssl.SSLContext:
        key, cert, additional = pkcs12.load_key_and_certificates(
            pfx_data,
            cert_password.encode("utf-8"),
        )
        if key is None or cert is None:
            raise RuntimeError("BLUETTI P12 does not contain a private key/certificate")

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        additional_pem = b""
        for item in additional or []:
            item_pem = item.public_bytes(serialization.Encoding.PEM)
            cert_pem += item_pem
            additional_pem += item_pem

        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        cert_file = tempfile.NamedTemporaryFile(
            prefix="bluetti-iot-", suffix=".crt", delete=False
        )
        key_file = tempfile.NamedTemporaryFile(
            prefix="bluetti-iot-", suffix=".key", delete=False
        )
        cert_file.write(cert_pem)
        key_file.write(key_pem)
        cert_file.close()
        key_file.close()
        self._temp_files.extend([cert_file.name, key_file.name])

        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)

        # BLUETTI Android 3.1.3 embeds legacy CA certificates whose
        # BasicConstraints extension is CA:TRUE but is not marked critical.
        # Recent Python/OpenSSL default contexts enable VERIFY_X509_STRICT,
        # which rejects that otherwise valid app trust anchor. Disable only
        # strict RFC-profile enforcement for this dedicated MQTT context.
        # Signature verification, validity checks, CERT_REQUIRED and hostname
        # verification remain enabled.
        strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
        if strict_flag and (ctx.verify_flags & strict_flag):
            ctx.verify_flags &= ~strict_flag
            _LOGGER.info(
                "BLUETTI IoT MQTT disabled VERIFY_X509_STRICT for "
                "legacy app-embedded CA compatibility"
            )

        # BLUETTI's Android PKI currently issues a legacy client certificate
        # whose RSA key is rejected by OpenSSL's default security level on
        # recent Python/Home Assistant builds ("EE_KEY_TOO_SMALL"). Lower the
        # security level only for this dedicated BLUETTI MQTT TLS context.
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            _LOGGER.info(
                "BLUETTI IoT MQTT TLS context using OpenSSL SECLEVEL=1 "
                "for legacy BLUETTI client certificate"
            )
        except ssl.SSLError as err:
            raise RuntimeError(
                f"Unable to configure BLUETTI MQTT TLS security level: {err}"
            ) from err

        # The BLUETTI P12 also contains the PKI CA/intermediate certificates
        # used by the IoT service. Recent Home Assistant containers may not
        # have that private/legacy issuer in the system CA bundle, which causes
        # CERTIFICATE_VERIFY_FAILED when connecting to iot.bluettipower.com.
        # Add only the CA material supplied by BLUETTI to this dedicated TLS
        # context; keep certificate verification and hostname checks enabled.
        if additional_pem:
            try:
                ctx.load_verify_locations(
                    cadata=additional_pem.decode("ascii")
                )
                _LOGGER.info(
                    "BLUETTI IoT MQTT loaded %s PKI CA/intermediate certificate(s)",
                    len(additional or []),
                )
            except Exception as err:
                raise RuntimeError(
                    f"Unable to load BLUETTI IoT CA chain from P12: {err}"
                ) from err

        # Android 3.1.3 embeds two BLUETTI self-signed CA certificates and
        # uses them as trust anchors for the IoT MQTT channel. Trust those
        # exact app-provided roots only inside this dedicated MQTT context.
        ctx.load_verify_locations(cadata=_BLUETTI_MQTT_ROOTS_PEM)
        _LOGGER.info(
            "BLUETTI IoT MQTT loaded Android app embedded trust anchors"
        )

        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_cert_chain(cert_file.name, key_file.name)
        return ctx

    @staticmethod
    def _request_sign(sid: str, path: str, current_utc_time: int) -> str:
        # BluettiCertUtils.getRequestSign(): TreeMap sorted by key, then
        # MD5(...).upper(). Long.toHexString() is used for currentUtcTime.
        values = {
            "currentUtcTime": format(int(current_utc_time), "x").lower(),
            "url": path,
            "x-app-key": _APP_KEY,
            "x-app-ver": _APP_VERSION,
            "x-os": "android",
            "x-sid": sid,
        }
        canonical = "&".join(f"{key}={values[key]}" for key in sorted(values))
        return hashlib.md5(canonical.encode("utf-8")).hexdigest().upper()

    @staticmethod
    def _aes_decrypt_hex(ciphertext_hex: str, password: str) -> str:
        data = bytes.fromhex(ciphertext_hex)
        cipher = Cipher(algorithms.AES(password.encode("utf-8")), modes.ECB())
        decryptor = cipher.decryptor()
        padded = decryptor.update(data) + decryptor.finalize()
        unpadder = PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        return plain.decode("utf-8").strip("\x00")

    @staticmethod
    def _aes_encrypt_hex(value: str, password: str) -> str:
        padder = PKCS7(128).padder()
        padded = padder.update(value.encode("utf-8")) + padder.finalize()
        cipher = Cipher(algorithms.AES(password.encode("utf-8")), modes.ECB())
        encryptor = cipher.encryptor()
        encrypted = encryptor.update(padded) + encryptor.finalize()
        return encrypted.hex().upper()

    @staticmethod
    def _get_time_factor(utc_time: int | float) -> int:
        timestamp = int(utc_time)
        if timestamp > 9_999_999_999:
            timestamp //= 1000
        return (timestamp - 1_371_517_200) // 30

    @classmethod
    def _generate_totp(cls, first: str, second: str, utc_time: int) -> str:
        """MQTT TOTP from net.poweroak.lib_mqtt.utils.TotpUtils."""
        factor = cls._get_time_factor(utc_time)

        factor_bytes = factor.to_bytes(8, "big", signed=False)
        key = cls._build_kvalue(first, second).encode("utf-8")

        msg_md5 = hashlib.md5(factor_bytes).hexdigest().upper()
        key_md5 = hashlib.md5(key).hexdigest().upper()

        # TotpUtils.encrypt(): key MD5 char, then message MD5 char.
        mixed = "".join(
            key_char + msg_char
            for key_char, msg_char in zip(key_md5, msg_md5)
        ).encode("utf-8")

        offset = mixed[-1] & 0x0F
        binary = (
            ((mixed[offset] & 0x7F) << 24)
            | ((mixed[offset + 1] & 0xFF) << 16)
            | ((mixed[offset + 2] & 0xFF) << 8)
            | (mixed[offset + 3] & 0xFF)
        )
        return f"{binary % 100_000_000:08d}"

    @classmethod
    def _generate_pki_totp(
        cls,
        first: str,
        second: str,
        utc_time: int,
    ) -> str:
        """PKI/PFX TOTP compatible with the certificate flow.

        The certificate endpoint was empirically confirmed to accept the
        original six-character salt split used by the previous implementation,
        while the MQTT library TotpUtils uses the two-character split. Keep
        these algorithms separate: sharing one helper causes either PFX
        issuance or MQTT authentication to fail.
        """
        timestamp = int(utc_time)
        if timestamp > 9_999_999_999:
            timestamp //= 1000
        factor = (timestamp - 1_371_517_200) // 30

        factor_bytes = factor.to_bytes(8, "big", signed=False)

        salt = "ga3sa4hj6kfl"
        prefix = salt[:6]
        suffix = salt.replace(prefix, "")
        key_value = (
            first[:2]
            + prefix
            + second
            + suffix
            + first[-2:]
        )
        key = key_value.encode("utf-8")

        msg_md5 = hashlib.md5(factor_bytes).hexdigest().upper()
        key_md5 = hashlib.md5(key).hexdigest().upper()
        mixed = "".join(
            key_char + msg_char
            for key_char, msg_char in zip(key_md5, msg_md5)
        ).encode("utf-8")

        offset = mixed[-1] & 0x0F
        binary = (
            ((mixed[offset] & 0x7F) << 24)
            | ((mixed[offset + 1] & 0xFF) << 16)
            | ((mixed[offset + 2] & 0xFF) << 8)
            | (mixed[offset + 3] & 0xFF)
        )
        return f"{binary % 100_000_000:08d}"

    @staticmethod
    def _build_kvalue(first: str, second: str) -> str:
        if not first or not second or len(first) < 2:
            raise ValueError("Invalid BLUETTI TOTP inputs")

        # Exact Android 3.1.3 TotpUtils.buildKvalue():
        #   first2 = first.substring(0, 2)
        #   last2  = first.substring(first.length() - 2)
        #   prefix = "ga3sa4hj6kfl".substring(0, 6) -> "ga3sa4"
        #   suffix = salt.replace(prefix, "")        -> "hj6kfl"
        salt = "ga3sa4hj6kfl"
        prefix = salt[:6]
        suffix = salt.replace(prefix, "")
        return first[:2] + prefix + second + suffix + first[-2:]
