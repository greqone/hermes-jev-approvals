"""LAN decider exception, pinned against the v0.6.0 https boundary.

The public credential boundary stays https-only, and so does loopback: the
upstream boundary test treats 127.0.0.1 / localhost as a network leg for a
credential and refuses it on purpose. The one extra door is a keyless
http(s) URL whose host is an RFC1918 address, because the Mac decision
proxy (192.168.0.150:11435) has no TLS and must not receive a bearer token.
A configured key_env closes that door again.
"""
import importlib.util
import os
import pathlib

os.environ["JEV_APPROVAL_LOG_MAX_BYTES"] = "0"

_HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("jev_lan_probe", _HERE.parent / "__init__.py")
assert spec and spec.loader
jev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jev)

jev._setting = lambda key, default=None: default  # type: ignore[attr-defined]

MAC = "http://192.168.0.150:11435/v1"
assert jev._validated_base_url(MAC) == MAC
assert jev._route_for(MAC) == ("/systemone", "", "")

for host in ("10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.1.1"):
    url = f"http://{host}:11435/v1"
    assert jev._validated_base_url(url) == url, host
    assert jev._is_rfc1918(host) is True, host

# A key named for this endpoint closes the cleartext door, LAN included.
jev._setting = lambda key, default=None: "LAN_KEY" if key == "key_env" else default  # type: ignore[attr-defined]
try:
    jev._validated_base_url(MAC)
    raise AssertionError("key_env was allowed to ride cleartext http to the LAN")
except RuntimeError as exc:
    assert "https" in str(exc), exc
finally:
    jev._setting = lambda key, default=None: default  # type: ignore[attr-defined]

# Loopback, public hosts and non-http schemes stay refused. v0.6.0 cases.
for candidate, expected in {
    "http://127.0.0.1:11435/v1": "https",
    "http://localhost:11435/v1": "https",
    "http://openrouter.ai/api/alpha": "https",
    "http://8.8.8.8/v1": "https",
    "ftp://192.168.0.150/v1": "http or https",
    "https://192.168.0.150:11435/v1?token=AKIAdeadbeef": "query string",
}.items():
    try:
        jev._validated_base_url(candidate)
        raise AssertionError(f"{candidate!r} was accepted")
    except RuntimeError as exc:
        assert expected in str(exc), (candidate, exc)
        assert "AKIAdeadbeef" not in str(exc)

# /v1 on an RFC1918 host is the systemone route; a public custom host is not.
assert jev._route_for("http://192.168.0.150:11435/v1/")[0] == "/systemone"
assert jev._route_for("https://jev.example/v1") == ("", "", "")
assert jev._is_rfc1918("openrouter.ai") is False
assert jev._is_rfc1918("127.0.0.1") is False
assert jev._is_rfc1918("192.168.0.150.evil.example") is False
assert jev._is_rfc1918("172.15.0.1") is False
assert jev._is_rfc1918("172.32.0.1") is False

print("lan decider: keyless RFC1918 http accepted; loopback, keyed and public refused")
