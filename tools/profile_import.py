#!/usr/bin/env python3
"""Prepare a private LiteClient profile bundle from local VPN profiles."""

import argparse
import base64
import binascii
from dataclasses import dataclass, field, replace
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, unquote_plus, urlsplit


MAX_INPUT = 256 * 1024
MAX_LINK = 4096
MAX_PROFILES = 128
MAX_JSON_DEPTH = 24
FINGERPRINT = Path(__file__).resolve().parents[1] / "package/files/fingerprint.fpt"
REALITY_QUERY = {"type", "security", "encryption", "flow", "fp", "pbk", "sni", "sid"}
HYSTERIA_QUERY = {"sni", "insecure", "pinSHA256", "obfs", "obfs-password"}


class ProfileError(ValueError):
    """Failure locations and messages must never include raw profile data."""


class CliParser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments. Pass profile data on standard input.\n")


@dataclass(frozen=True)
class Endpoint:
    plane: str
    options: dict[str, str] = field(repr=False)
    secrets: dict[str, str] = field(repr=False)
    label: str = field(default="", repr=False)


def require(condition, location, reason):
    if not condition:
        raise ProfileError(f"{location}: {reason}")


def decode(value, location, form=False):
    require(not re.search(r"%(?![0-9a-fA-F]{2})", value), location, "invalid escape")
    try:
        result = (unquote_plus if form else unquote)(value, errors="strict")
    except UnicodeError:
        raise ProfileError(f"{location}: invalid UTF-8") from None
    require(not re.search(r"[\x00-\x1f\x7f]", result), location, "contains control characters")
    return result


def query_fields(query, allowed):
    result = {}
    if not query:
        return result
    for index, item in enumerate(query.split("&"), 1):
        location = f"query[{index}]"
        name, sep, value = item.partition("=")
        require(sep and ";" not in item, location, "expected a key and value")
        name = decode(name, location, form=True)
        require(name in allowed, location, "unsupported parameter")
        require(name not in result, f"query.{name}", "duplicate parameter")
        result[name] = decode(value, f"query.{name}", form=True)
    return result


def dns_name(name, location):
    labels = name.split(".")
    require(
        0 < len(name) <= 253
        and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part) for part in labels),
        location, "expected an ASCII DNS name",
    )
    return name


def endpoint_host(host, location):
    if ":" in host:
        require(re.fullmatch(r"[a-fA-F0-9:.]+", host), location, "invalid IPv6 address")
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            raise ProfileError(f"{location}: invalid IPv6 address") from None
    return dns_name(host, location)


def address(authority, hysteria):
    match = re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5})(?:-([0-9]{1,5}))?)?", authority)
    require(match is not None, "address", "invalid host or port syntax")
    host, first, last = match.groups()
    if host.startswith("["):
        require(":" in host, "address.host", "expected a bracketed IPv6 address")
        host = host[1:-1]
    host = endpoint_host(host, "address.host")
    require(hysteria or first is not None, "address.port", "REALITY needs an explicit port")
    port = int(first) if first is not None else 443
    require(1 <= port <= 65535, "address.port", "port outside 1–65535")
    if last is not None:
        require(hysteria and port < int(last) <= 65535, "address.port", "invalid UDP range")
        return host, f"{port}-{int(last)}"
    return host, str(port)


def reality(user, host, port, query, paths=None, *, xhttp_path=None):
    def location(name):
        if paths is not None:
            return paths[name]
        return "userinfo" if name == "uuid" else f"query.{name}"

    network = query.get("type")
    require(network in ("tcp", "raw") or (network == "xhttp" and xhttp_path is not None),
            location("type"), "unsupported transport in this profile format")
    require(query.get("security") == "reality", location("security"), "REALITY is required")
    require(query.get("encryption", "none") == "none", location("encryption"), "unsupported VLESS encryption")
    require(query.get("fp") == "firefox", location("fp"), "expected the explicit Firefox fingerprint")
    require(re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", user),
            location("uuid"), "expected a UUID")
    sni = dns_name(query.get("sni", ""), location("sni"))
    key = query.get("pbk", "")
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", key), location("pbk"), "expected a base64url public key")
    public_key = base64.urlsafe_b64decode(key + "=")
    require(base64.urlsafe_b64encode(public_key).decode().rstrip("=") == key,
            location("pbk"), "noncanonical public key")
    sid = query.get("sid", "")
    require(re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", sid), location("sid"), "invalid short ID")
    flow = query.get("flow", "none")
    require(flow in ("none", "xtls-rprx-vision", "xtls-rprx-vision-udp443"), location("flow"), "unsupported flow")
    options = {
        "node": host, "port": port, "sni": sni, "public_key": key, "short_id": sid.lower(),
        "flow": flow, "fingerprint": "firefox",
    }
    if xhttp_path is not None:
        options["xhttp_path"] = xhttp_path
    return Endpoint("reality", options, {"uuid": user.lower()})


def hysteria(user, host, port, query):
    # The reference applies its certificate pin in addition to normal validation
    # unless insecure is explicit. LiteClient supports the pin-only trust mode.
    pin = query.get("pinSHA256", "")
    require(re.fullmatch(r"[0-9a-fA-F]{64}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31}", pin),
            "query.pinSHA256", "a SHA-256 certificate pin is required")
    require(query.get("insecure") in ("1", "true", "True", "TRUE", "t", "T"),
            "query.insecure", "this build cannot preserve CA validation")
    sni = dns_name(query.get("sni") or host, "query.sni")
    obfs = query.get("obfs")
    if obfs is None:
        require("obfs-password" not in query, "query.obfs-password", "requires an obfuscation mode")
        password = None
    else:
        require(obfs.lower() == "salamander", "query.obfs", "unsupported obfuscation mode")
        password = query.get("obfs-password", "")
    return hysteria_endpoint(host, port, sni, pin.replace(":", "").lower(), user, password,
                             "userinfo", "query.obfs-password")


def hysteria_endpoint(host, port, sni, pin, auth, password, auth_path, password_path):
    require(0 < len(auth.encode()) < 512, auth_path, "invalid account length")
    secrets = {"auth": auth}
    if password is not None:
        require(0 < len(password.encode()) < 512, password_path, "invalid password length")
        secrets["obfs"] = password
    return Endpoint("hysteria", {
        "node": host, "port": port, "sni": sni, "pin": pin,
    }, secrets)


def parse_link(link):
    require(0 < len(link) <= MAX_LINK, "uri", "invalid link length")
    require(re.fullmatch(r"[\x21-\x7e]+", link), "uri", "use percent encoding for spaces and non-ASCII")
    try:
        parsed = urlsplit(link)
    except ValueError:
        raise ProfileError("uri: invalid authority") from None
    is_hysteria = parsed.scheme in ("hysteria2", "hy2")
    require(is_hysteria or parsed.scheme == "vless", "uri.scheme", "unsupported link scheme")
    require(parsed.path in ("", "/") if is_hysteria else not parsed.path, "uri.path", "unexpected path")
    require(parsed.netloc.count("@") == 1, "userinfo", "expected one account")
    userinfo, authority = parsed.netloc.split("@")
    require(re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:%-]+", userinfo),
            "userinfo", "invalid URI account syntax")
    user = decode(userinfo, "userinfo")
    host, port = address(authority, is_hysteria)
    query = query_fields(parsed.query, HYSTERIA_QUERY if is_hysteria else REALITY_QUERY)
    # The fragment is display metadata and has no effect on the endpoint.
    endpoint = (hysteria if is_hysteria else reality)(user, host, port, query)
    return replace(endpoint, label=decode(parsed.fragment, "uri.fragment"))


def json_depth(text):
    depth = 0
    in_string = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif in_string and char == "\\":
            escaped = True
        elif char == '"':
            in_string = not in_string
        elif not in_string:
            if char in "{[":
                depth += 1
                require(depth <= MAX_JSON_DEPTH, "input.json", "nesting exceeds the limit")
            elif char in "}]":
                depth -= 1
                require(depth >= 0, "input.json", "invalid JSON")


def unique_json_fields(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, "input.json", "duplicate object member")
        fields[key] = value
    return fields


def reject_json_number(_value):
    raise ProfileError("input.json: expected integer numbers")


def object_fields(value, path, allowed, known_unsupported=()):
    require(isinstance(value, dict), path, "expected an object")
    for position, key in enumerate(value, 1):
        if key not in allowed:
            # Unknown key names may contain account data. Only built-in field
            # names may be emitted in diagnostics.
            member = key if key in known_unsupported else f"members[{position}]"
            raise ProfileError(f"{path}.{member}: unsupported field")
    return value


def string_field(data, key, path, default=None):
    value = data.get(key, default)
    require(isinstance(value, str) and len(value) <= MAX_LINK, f"{path}.{key}", "expected a bounded string")
    require(not re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", value), f"{path}.{key}", "invalid string")
    return value


def single_entry(values, path):
    require(isinstance(values, list) and len(values) == 1, path, "expected exactly one entry")
    return values[0]


def integer_port(value, path):
    require(type(value) is int and 1 <= value <= 65535, path, "expected an integer port in 1–65535")
    return str(value)


def xray_profile(profile, path):
    profile = object_fields(profile, path, {"remarks", "outbounds"},
                            {"inbounds", "routing", "dns", "observatory", "burstObservatory", "policy"})
    out_path = f"{path}.outbounds[0]"
    outbound = object_fields(single_entry(profile.get("outbounds"), f"{path}.outbounds"), out_path,
                             {"tag", "protocol", "settings", "streamSettings"},
                             {"mux", "proxySettings", "sendThrough"})
    require(outbound.get("protocol") == "vless", f"{out_path}.protocol", "only VLESS is supported")
    tag = string_field(outbound, "tag", out_path, "")
    label = string_field(profile, "remarks", path, tag)

    stream_path = f"{out_path}.streamSettings"
    stream = object_fields(outbound.get("streamSettings"), stream_path,
                           {"network", "security", "realitySettings", "tcpSettings", "rawSettings", "xhttpSettings"},
                           {"sockopt", "finalmask", "tlsSettings", "splithttpSettings", "grpcSettings", "wsSettings"})
    network = string_field(stream, "network", stream_path, "tcp").lower()
    require(network == "xhttp" or "xhttpSettings" not in stream, f"{stream_path}.xhttpSettings",
            "requires XHTTP transport")
    require(not ("tcpSettings" in stream and "rawSettings" in stream), stream_path,
            "use one raw transport settings field")
    for name in ("tcpSettings", "rawSettings"):
        if name in stream:
            require(network in ("tcp", "raw"), f"{stream_path}.{name}", "requires raw TCP transport")
            object_fields(stream[name], f"{stream_path}.{name}", set(), {"header", "acceptProxyProtocol"})

    security_path = f"{stream_path}.realitySettings"
    security = object_fields(stream.get("realitySettings"), security_path,
                             {"fingerprint", "serverName", "publicKey", "password", "shortId"},
                             {"spiderX", "mldsa65Verify"})
    require(("publicKey" in security) != ("password" in security), security_path,
            "expected exactly one REALITY public key")
    key_field = "password" if "password" in security else "publicKey"

    settings_path = f"{out_path}.settings"
    settings = outbound.get("settings")
    if isinstance(settings, dict) and "vnext" in settings:
        object_fields(settings, settings_path, {"vnext"}, {"address", "id"})
        remote_path = f"{settings_path}.vnext[0]"
        remote = object_fields(single_entry(settings["vnext"], f"{settings_path}.vnext"),
                               remote_path, {"address", "port", "users"})
        user_path = f"{remote_path}.users[0]"
        user = object_fields(single_entry(remote.get("users"), f"{remote_path}.users"),
                             user_path, {"id", "encryption", "flow"}, {"level", "reverse"})
    else:
        remote_path = user_path = settings_path
        remote = user = object_fields(settings, settings_path,
                                      {"address", "port", "id", "encryption", "flow"}, {"level", "reverse"})

    host = endpoint_host(string_field(remote, "address", remote_path), f"{remote_path}.address")
    port = integer_port(remote.get("port"), f"{remote_path}.port")
    flow = string_field(user, "flow", user_path, "")
    require(flow != "none", f"{user_path}.flow", "Xray represents an empty flow by omitting it or using an empty string")
    sni = string_field(security, "serverName", security_path)
    xhttp_path = None
    if network == "xhttp":
        require(flow == "", f"{user_path}.flow", "XHTTP requires VLESS without Vision")
        transport_path = f"{stream_path}.xhttpSettings"
        transport = object_fields(stream.get("xhttpSettings", {}), transport_path, {"path", "host", "mode"},
                                  {"headers", "extra", "downloadSettings", "xmux", "noGRPCHeader", "xPaddingBytes"})
        mode = string_field(transport, "mode", transport_path, "")
        # Xray's Dial selects stream-one for REALITY with no downloadSettings.
        require(mode in ("", "auto", "stream-one"), f"{transport_path}.mode", "only stream-one is supported")
        authority = string_field(transport, "host", transport_path, "")
        require(authority in ("", sni), f"{transport_path}.host", "HTTP authority must equal the REALITY server name")
        configured_path = string_field(transport, "path", transport_path, "")
        # GetNormalizedPath supplies a leading slash and lc_xhttp_open appends the trailing slash.
        xhttp_path = configured_path if configured_path.startswith("/") else f"/{configured_path}"
        require(re.fullmatch(r"/[a-zA-Z0-9._~/-]{0,124}", xhttp_path), f"{transport_path}.path",
                "expected an absolute path without query or escapes")
    query = {
        "type": network,
        "security": string_field(stream, "security", stream_path),
        "encryption": string_field(user, "encryption", user_path),
        "fp": string_field(security, "fingerprint", security_path).lower(),
        "pbk": string_field(security, key_field, security_path),
        "sni": sni,
        "sid": string_field(security, "shortId", security_path, ""),
        "flow": flow or "none",
    }
    paths = {
        "type": f"{stream_path}.network", "security": f"{stream_path}.security",
        "encryption": f"{user_path}.encryption", "uuid": f"{user_path}.id", "flow": f"{user_path}.flow",
        "fp": f"{security_path}.fingerprint", "pbk": f"{security_path}.{key_field}",
        "sni": f"{security_path}.serverName", "sid": f"{security_path}.shortId",
    }
    endpoint = reality(string_field(user, "id", user_path), host, port, query, paths, xhttp_path=xhttp_path)
    return replace(endpoint, label=label)


def sing_box_hysteria(outbound, out_path):
    object_fields(outbound, out_path, {"type", "tag", "server", "server_port", "password", "obfs", "tls"},
                  {"network", "detour", "server_ports", "hop_interval", "hop_interval_max", "udp_timeout",
                   "up_mbps", "down_mbps", "domain_resolver", "quic", "realm"})
    host = endpoint_host(string_field(outbound, "server", out_path), f"{out_path}.server")
    port = integer_port(outbound.get("server_port"), f"{out_path}.server_port")
    auth = string_field(outbound, "password", out_path)
    label = string_field(outbound, "tag", out_path, "")

    tls_path = f"{out_path}.tls"
    tls = object_fields(outbound.get("tls"), tls_path,
                        {"enabled", "server_name", "certificate_sha256", "insecure", "alpn"},
                        {"certificate", "certificate_path", "certificate_public_key_sha256", "disable_sni",
                         "engine", "client_certificate", "client_key", "min_version", "max_version", "ech"})
    require(tls.get("enabled") is True, f"{tls_path}.enabled", "TLS must be enabled")
    require(type(tls.get("insecure", False)) is bool, f"{tls_path}.insecure", "expected a boolean")
    require(tls.get("alpn") in (None, [], "h3", ["h3"]), f"{tls_path}.alpn", "only h3 is supported")
    sni = dns_name(string_field(tls, "server_name", tls_path), f"{tls_path}.server_name")
    pin_path = f"{tls_path}.certificate_sha256"
    pin = tls.get("certificate_sha256")
    if isinstance(pin, list):
        pin = single_entry(pin, pin_path)
    require(isinstance(pin, str) and re.fullmatch(r"[A-Za-z0-9+/]{43}=", pin),
            pin_path, "expected a base64 SHA-256 leaf certificate pin")
    digest = base64.b64decode(pin)
    require(base64.b64encode(digest).decode() == pin, pin_path, "noncanonical certificate pin")

    password = None
    obfs_path = f"{out_path}.obfs"
    if "obfs" in outbound:
        obfs = object_fields(outbound["obfs"], obfs_path, {"type", "password"})
        require(obfs.get("type") == "salamander", f"{obfs_path}.type", "only Salamander is supported")
        password = string_field(obfs, "password", obfs_path)
    endpoint = hysteria_endpoint(host, port, sni, digest.hex(), auth, password,
                                 f"{out_path}.password", f"{obfs_path}.password")
    return replace(endpoint, label=label)


def sing_box_vless(outbound, path):
    object_fields(outbound, path, {"type", "tag", "server", "server_port", "uuid", "flow", "packet_encoding", "tls"},
                  {"network", "detour", "transport", "multiplex", "domain_resolver", "bind_interface"})
    host = endpoint_host(string_field(outbound, "server", path), f"{path}.server")
    port = integer_port(outbound.get("server_port"), f"{path}.server_port")
    uuid = string_field(outbound, "uuid", path)
    label = string_field(outbound, "tag", path, "")
    flow = string_field(outbound, "flow", path, "")
    require(flow in ("", "xtls-rprx-vision"), f"{path}.flow", "unsupported sing-box VLESS flow")
    encoding = outbound.get("packet_encoding")
    if encoding is None:
        encoding = "xudp"
    require(encoding in ("", "xudp"), f"{path}.packet_encoding", "only plain UDP and XUDP are supported")
    require(encoding or not flow, f"{path}.packet_encoding", "plain UDP with Vision is unsupported")

    tls_path = f"{path}.tls"
    tls = object_fields(outbound.get("tls"), tls_path, {"enabled", "server_name", "utls", "reality"},
                        {"alpn", "engine", "insecure", "disable_sni", "min_version", "max_version", "ech"})
    require(tls.get("enabled") is True, f"{tls_path}.enabled", "TLS must be enabled")
    utls_path = f"{tls_path}.utls"
    utls = object_fields(tls.get("utls"), utls_path, {"enabled", "fingerprint"})
    require(utls.get("enabled") is True, f"{utls_path}.enabled", "uTLS must be enabled")
    security_path = f"{tls_path}.reality"
    security = object_fields(tls.get("reality"), security_path, {"enabled", "public_key", "short_id"})
    require(security.get("enabled") is True, f"{security_path}.enabled", "REALITY must be enabled")
    query = {
        "type": "tcp", "security": "reality", "flow": flow or "none",
        "sni": string_field(tls, "server_name", tls_path),
        "fp": string_field(utls, "fingerprint", utls_path),
        "pbk": string_field(security, "public_key", security_path),
        "sid": string_field(security, "short_id", security_path, ""),
    }
    paths = {"type": f"{path}.transport", "security": security_path, "encryption": path,
             "flow": f"{path}.flow", "uuid": f"{path}.uuid", "sni": f"{tls_path}.server_name",
             "fp": f"{utls_path}.fingerprint", "pbk": f"{security_path}.public_key",
             "sid": f"{security_path}.short_id"}
    endpoint = reality(uuid, host, port, query, paths)
    return replace(endpoint, label=label, options={**endpoint.options, "packet_encoding": encoding or "plain"})


def sing_box_profile(profile, path):
    profile = object_fields(profile, path, {"outbounds"},
                            {"inbounds", "route", "dns", "endpoints", "services", "log", "experimental"})
    out_path = f"{path}.outbounds[0]"
    outbound = single_entry(profile.get("outbounds"), f"{path}.outbounds")
    require(isinstance(outbound, dict), out_path, "expected an object")
    kind = outbound.get("type")
    if kind == "hysteria2":
        return sing_box_hysteria(outbound, out_path)
    if kind == "vless":
        return sing_box_vless(outbound, out_path)
    raise ProfileError(f"{out_path}.type: only Hysteria 2 and VLESS are supported")


JSON_PROFILES = {"xray-json": xray_profile, "sing-box-json": sing_box_profile}


def parse_json_profiles(data, profile_parser):
    try:
        text = data.decode("utf-8")
        json_depth(text)
        document = json.loads(text, object_pairs_hook=unique_json_fields,
                              parse_constant=reject_json_number, parse_float=reject_json_number)
    except ProfileError:
        raise
    except (ValueError, RecursionError):
        raise ProfileError("input.json: invalid JSON") from None
    profiles = document if isinstance(document, list) else [document]
    require(0 < len(profiles) <= MAX_PROFILES, "input", "invalid profile count")
    return [profile_parser(profile, f"profiles[{index}]") for index, profile in enumerate(profiles, 1)]


def parse_feed(data, encoding):
    require(len(data) <= MAX_INPUT, "input", "subscription exceeds the size limit")
    if encoding in JSON_PROFILES:
        return parse_json_profiles(data, JSON_PROFILES[encoding])
    if encoding == "base64":
        try:
            data = base64.b64decode(data.rstrip(b"\r\n"), validate=True)
        except (ValueError, binascii.Error):
            raise ProfileError("input: invalid standard base64") from None
    require(data.lstrip()[:1] not in (b"{", b"["), "input.format", "select the JSON profile format explicitly")
    try:
        lines = data.decode("ascii").split("\n")
    except UnicodeError:
        raise ProfileError("input: expected ASCII share links") from None
    links = [line.removesuffix("\r") for line in lines if line not in ("", "\r")]
    require(0 < len(links) <= MAX_PROFILES, "input", "invalid profile count")
    profiles = []
    for index, link in enumerate(links, 1):
        try:
            profiles.append(parse_link(link))
        except ProfileError as error:
            raise ProfileError(f"profiles[{index}].{error}") from None
    return profiles


def write_private(path, data):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
        output.write(data)


def preflight(binary, directory, endpoint, index):
    credential_paths = {}
    for name, value in endpoint.secrets.items():
        path = directory / f"{index:03d}-{name}"
        write_private(path, value + "\n")
        credential_paths[name] = path
    options = endpoint.options
    remote = [options["node"], options["port"], options["sni"]]
    if endpoint.plane == "reality":
        args = [str(FINGERPRINT), *remote, options["public_key"], options["short_id"],
                f"@{credential_paths['uuid']}", "15001"]
        if options["flow"] != "none":
            args += ["-f", options["flow"]]
        if "packet_encoding" in options:
            args += ["-e", options["packet_encoding"]]
        if "xhttp_path" in options:
            args += ["--xhttp-path", options["xhttp_path"]]
    else:
        obfs = f"@{credential_paths['obfs']}" if "obfs" in credential_paths else "-"
        args = ["-H", *remote, f"@{credential_paths['auth']}", obfs, "15001", "-p", options["pin"]]
    try:
        result = subprocess.run(
            [binary, *args, "--check-config"], timeout=5,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ProfileError(f"profiles[{index}].engine: could not complete native preflight") from None
    require(result.returncode == 0, f"profiles[{index}].engine", "native preflight rejected the endpoint")
    return {
        "plane": endpoint.plane,
        "label": endpoint.label,
        "options": options,
        "credentials": {name: path.name for name, path in credential_paths.items()},
    }


def prepare(profiles, binary, output):
    require(os.name == "posix", "output", "requires POSIX file permissions")
    with tempfile.TemporaryDirectory(prefix="lite-profile-") as staging:
        staging = Path(staging)
        entries = [preflight(binary, staging, profile, index) for index, profile in enumerate(profiles, 1)]
        if output is not None:
            # Exclusive mkdir protects an existing output. The manifest is written
            # last, after every credential and every native check has succeeded.
            output.mkdir(mode=0o700)
            try:
                for path in staging.iterdir():
                    write_private(output / path.name, path.read_text(encoding="utf-8"))
                manifest = output / ".profile.json"
                write_private(manifest, json.dumps({"schema": 1, "profiles": entries}, indent=2) + "\n")
                os.replace(manifest, output / "profile.json")
            except OSError:
                shutil.rmtree(output)
                raise


def main():
    parser = CliParser(description=__doc__)
    parser.add_argument("--format", choices=("uri", "base64", *JSON_PROFILES), default="uri")
    parser.add_argument("--binary", required=True, type=Path, help="trusted lc-tunnel build for offline preflight")
    parser.add_argument("--output", type=Path, help="new directory for the bundle; omit to validate only")
    args = parser.parse_args()
    try:
        profiles = parse_feed(sys.stdin.buffer.read(MAX_INPUT + 1), args.format)
        prepare(profiles, str(args.binary.absolute()), args.output)
    except ProfileError as error:
        print(error, file=sys.stderr)
        return 2
    except OSError:
        print("input/output: could not read input or write the private bundle", file=sys.stderr)
        return 2
    print(f"Validated {len(profiles)} profile(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
