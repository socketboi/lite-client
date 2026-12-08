import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from tools import profile_import as importer


FEED = (Path(__file__).parent / "fixtures/share-links.txt").read_bytes()
XRAY = (Path(__file__).parent / "fixtures/xray-outbound.json").read_bytes()
SING_BOX = (Path(__file__).parent / "fixtures/sing-box-outbound.json").read_bytes()
SING_BOX_VLESS = (Path(__file__).parent / "fixtures/sing-box-vless.json").read_bytes()
REALITY, HYSTERIA, HOPPING = FEED.decode("ascii").splitlines()


class ProfileParsingTests(unittest.TestCase):
    def test_normalizes_reference_fields_and_keeps_credentials_separate(self):
        reality, hy, hopping = importer.parse_feed(FEED, "uri")
        self.assertEqual([reality.plane, hy.plane, hopping.plane], ["reality", "hysteria", "hysteria"])
        self.assertEqual(reality.label, "Example REALITY")
        self.assertEqual(reality.options["flow"], "xtls-rprx-vision")
        self.assertEqual(hy.options["port"], "443")
        self.assertEqual(hy.options["sni"], "hy.example")
        self.assertEqual(hy.secrets["auth"], "fixture+user:fixture:pass")
        self.assertEqual(hopping.options["port"], "40000-40010")
        self.assertEqual(hopping.options["node"], "2001:db8::1")
        self.assertEqual(hopping.secrets["obfs"], "fixture+word")

    def test_defaults_exactly_match_the_permitted_modes(self):
        link = REALITY.replace("&sid=0123abcd", "").replace("&flow=xtls-rprx-vision", "")
        result = importer.parse_link(link)
        self.assertEqual(result.options["flow"], "none")
        self.assertEqual(result.options["short_id"], "")

    def test_base64_and_crlf_preserve_every_profile(self):
        self.assertEqual(
            importer.parse_feed(base64.b64encode(FEED.replace(b"\n", b"\r\n")) + b"\n", "base64"),
            importer.parse_feed(FEED, "uri"),
        )

    def test_rejects_unsupported_transport_and_options_with_a_field_path(self):
        cases = [
            (REALITY.replace("type=tcp", f"type={kind}"), "query.type")
            for kind in ("xhttp", "grpc", "ws")
        ] + [
            (REALITY.replace("security=reality", "security=tls"), "query.security"),
            (REALITY.replace("fp=firefox", "fp=chrome"), "query.fp"),
            (REALITY.replace("&fp=firefox", ""), "query.fp"),
            (REALITY.replace("encryption=none", "encryption=new-mode"), "query.encryption"),
            (REALITY.replace("&fp=", "&finalmask=fragment&fp="), "unsupported parameter"),
            (REALITY.replace("&fp=", "&fp=firefox&fp="), "duplicate parameter"),
            (REALITY.replace("0123abcd", "012"), "query.sid"),
            (REALITY.replace("Tmo&sid", "Tmp&sid"), "query.pbk"),
            (HYSTERIA.replace("&insecure=1", ""), "query.insecure"),
            (HYSTERIA.replace("insecure=1", "insecure=0"), "query.insecure"),
            (HYSTERIA.replace("pinSHA256=", "pinSHA256=-"), "query.pinSHA256"),
            (HYSTERIA.replace("fixture%2Buser", "fixture%00user"), "userinfo"),
            (HOPPING.replace("40000-40010", "40000,40010"), "address"),
            (HOPPING.replace("40000-40010", "40010-40000"), "address.port"),
            (HOPPING.replace("obfs=salamander", "obfs=gecko"), "query.obfs"),
            (HOPPING.replace("&obfs=salamander", ""), "query.obfs-password"),
            (HOPPING.replace("fixture%2Bword", "fixture%ZZword"), "invalid escape"),
            ('{"routing":{"balancers":[{}]}}', "uri.scheme"),
        ]
        cases += [(f"{scheme}://fixture@node.example:443", "uri.scheme")
                  for scheme in ("trojan", "ss", "happ")]
        for index, (link, field) in enumerate(cases):
            with self.subTest(case=index), self.assertRaisesRegex(importer.ProfileError, field):
                importer.parse_link(link)

    def test_rejects_invalid_feed_without_including_credentials(self):
        bad_link = HYSTERIA.replace("fixture%2Buser", "private-fixture%0Auser")
        with self.assertRaisesRegex(importer.ProfileError, r"profiles\[2\].userinfo") as caught:
            importer.parse_feed((REALITY + "\n" + bad_link).encode(), "uri")
        self.assertNotIn("private-fixture", str(caught.exception))
        with self.assertRaisesRegex(importer.ProfileError, "invalid standard base64"):
            importer.parse_feed(b"not-base64", "base64")
        with self.assertRaisesRegex(importer.ProfileError, "input.format"):
            importer.parse_feed(b'{"routing":{"balancers":[{}]}}', "uri")
        with self.assertRaisesRegex(importer.ProfileError, "size limit"):
            importer.parse_feed(b"x" * (importer.MAX_INPUT + 1), "uri")

    def test_misplaced_link_is_not_echoed_by_argument_errors(self):
        result = subprocess.run(
            [sys.executable, str(importer.__file__), "--binary", "lc-tunnel", HYSTERIA],
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"standard input", result.stderr)
        self.assertNotIn(b"fixture", result.stdout + result.stderr)


class XrayParsingTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads(XRAY)
        self.outbound = self.profile["outbounds"][0]
        self.stream = self.outbound["streamSettings"]
        self.security = self.stream["realitySettings"]
        self.remote = self.outbound["settings"]["vnext"][0]
        self.user = self.remote["users"][0]

    def parse(self, profile=None):
        return importer.parse_feed(json.dumps(self.profile if profile is None else profile).encode(), "xray-json")

    def test_json_and_uri_have_the_same_normalized_endpoint(self):
        self.assertEqual(self.parse(), [importer.parse_link(REALITY)])
        self.assertEqual(self.parse([self.profile, self.profile]), self.parse() * 2)

    def test_xray_flattened_outbound_and_default_tcp(self):
        self.outbound["settings"] = {"address": "node.example", "port": 443, **self.user}
        self.security["password"] = self.security.pop("publicKey")
        del self.stream["network"]
        del self.stream["tcpSettings"]
        self.assertEqual(self.parse(), [importer.parse_link(REALITY)])

    def test_ipv6_and_xray_empty_flow(self):
        self.remote["address"] = "2001:db8::1"
        self.user["flow"] = ""
        endpoint, = self.parse()
        self.assertEqual(endpoint.options["flow"], "none")
        self.assertEqual(endpoint.options["node"], "2001:db8::1")
        self.remote["address"] = "fe80::1%eth0"
        with self.assertRaisesRegex(importer.ProfileError, r"vnext\[0\]\.address"):
            self.parse()

    def test_rejects_discarding_profile_policy(self):
        for field in ("inbounds", "routing", "dns", "observatory", "burstObservatory"):
            with self.subTest(field=field):
                with self.assertRaisesRegex(importer.ProfileError, rf"profiles\[2\]\.{field}"):
                    self.parse([self.profile, {**self.profile, field: {"fixture": True}}])
        self.profile["outbounds"].append({"tag": "direct", "protocol": "freedom"})
        with self.assertRaisesRegex(importer.ProfileError, r"profiles\[1\]\.outbounds:"):
            self.parse()

    def test_rejects_unimplemented_xray_transport_parameters(self):
        for network in ("grpc", "ws"):
            with self.subTest(network=network), self.assertRaisesRegex(importer.ProfileError, "streamSettings.network"):
                self.stream["network"] = network
                self.stream.pop("tcpSettings", None)
                self.parse()
        self.stream["network"] = "tcp"
        self.stream["finalmask"] = {"tcp": [{"type": "fragment"}]}
        with self.assertRaisesRegex(importer.ProfileError, "streamSettings.finalmask"):
            self.parse()
        del self.stream["finalmask"]
        self.security["fingerprint"] = "chrome"
        with self.assertRaisesRegex(importer.ProfileError, "realitySettings.fingerprint"):
            self.parse()

    def test_xhttp_stream_one_paths_follow_xray_normalization(self):
        self.stream["network"] = "xhttp"
        del self.stream["tcpSettings"]
        del self.user["flow"]
        for settings, expected in (({}, "/"), ({"path": "fixture"}, "/fixture"),
                                   ({"path": "/fixture/", "host": "tls.example", "mode": "auto"}, "/fixture/"),
                                   ({"path": "/fixture", "mode": "stream-one"}, "/fixture")):
            with self.subTest(settings=settings):
                self.stream["xhttpSettings"] = settings
                endpoint, = self.parse()
                self.assertEqual(endpoint.options["flow"], "none")
                self.assertEqual(endpoint.options["xhttp_path"], expected)

    def test_xhttp_does_not_discard_unsupported_settings(self):
        self.stream["network"] = "xhttp"
        del self.stream["tcpSettings"]
        for field, value in (("mode", "stream-up"), ("mode", "packet-up"),
                             ("host", "other.example"), ("path", "/fixture?token=fixture"),
                             ("path", "/%61"), ("headers", {"fixture": "secret"}),
                             ("downloadSettings", {}), ("xmux", {})):
            with self.subTest(field=field, value=value):
                self.user["flow"] = ""
                self.stream["xhttpSettings"] = {field: value}
                with self.assertRaisesRegex(importer.ProfileError, rf"\.xhttpSettings\.{field}:") as caught:
                    self.parse()
                self.assertNotIn("secret", str(caught.exception))
                self.assertNotIn("token=", str(caught.exception))
        self.stream["xhttpSettings"] = {}
        self.user["flow"] = "xtls-rprx-vision"
        with self.assertRaisesRegex(importer.ProfileError, r"\.flow:"):
            self.parse()
        self.user["flow"] = ""
        self.stream["tcpSettings"] = {}
        with self.assertRaisesRegex(importer.ProfileError, r"\.tcpSettings:"):
            self.parse()
        self.stream["network"] = "tcp"
        with self.assertRaisesRegex(importer.ProfileError, r"\.xhttpSettings:"):
            self.parse()

    def test_no_precedence_between_conflicting_fields(self):
        self.security["password"] = self.security["publicKey"]
        with self.assertRaisesRegex(importer.ProfileError, "exactly one REALITY public key"):
            self.parse()
        del self.security["password"]
        self.stream["rawSettings"] = {}
        with self.assertRaisesRegex(importer.ProfileError, "use one raw transport"):
            self.parse()

    def test_rejects_invalid_account_and_typed_port(self):
        self.remote["port"] = True
        with self.assertRaisesRegex(importer.ProfileError, r"vnext\[0\]\.port"):
            self.parse()
        self.remote["port"] = 443
        self.user.pop("encryption")
        with self.assertRaisesRegex(importer.ProfileError, r"users\[0\]\.encryption"):
            self.parse()

    def test_limits_and_sanitizes_malformed_json(self):
        for data, error in [
            (b'{"sensitive-object-key":0,"sensitive-object-key":1}', "duplicate object member"),
            (b'{"sensitive-object-key":[]}', r"members\[1\]"),
            (b'{"remarks":NaN}', "expected integer numbers"),
            (b'{"remarks":1.5}', "expected integer numbers"),
            (b'{"remarks":"', "invalid JSON"),
            (b'{"remarks":"\xff"}', "invalid JSON"),
            (b"[" * (importer.MAX_JSON_DEPTH + 1), "nesting exceeds"),
            (b" " * (importer.MAX_INPUT + 1), "size limit"),
        ]:
            with self.subTest(error=error), self.assertRaisesRegex(importer.ProfileError, error) as caught:
                importer.parse_feed(data, "xray-json")
            self.assertNotIn("sensitive-object-key", str(caught.exception))

    def test_brackets_and_quotes_in_label_do_not_count_as_objects(self):
        self.profile["remarks"] = '"[' * importer.MAX_JSON_DEPTH
        endpoint, = self.parse()
        self.assertEqual(endpoint.label, self.profile["remarks"])


class SingBoxParsingTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads(SING_BOX)
        self.outbound = self.profile["outbounds"][0]
        self.tls = self.outbound["tls"]

    def parse(self, profile=None):
        return importer.parse_feed(json.dumps(self.profile if profile is None else profile).encode(), "sing-box-json")

    def test_sing_box_and_uri_have_the_same_normalized_endpoint(self):
        expected = [importer.parse_link(HYSTERIA)]
        self.assertEqual(self.parse(), expected)
        self.assertEqual(self.parse([self.profile, self.profile]), expected * 2)
        for insecure in (False, True):
            with self.subTest(insecure=insecure):
                self.tls.update(insecure=insecure, alpn=["h3"])
                self.assertEqual(self.parse(), expected)
        pin, = self.tls["certificate_sha256"]
        self.tls["certificate_sha256"] = pin
        self.assertEqual(self.parse(), expected)

    def test_salamander_and_ipv6_preserve_port_and_sni(self):
        self.outbound.update(server="2001:db8::1", server_port=40000, password="fixture-account",
                             tag="Example UDP", obfs={"type": "salamander", "password": "fixture+word"})
        self.tls["server_name"] = "tls.example"
        self.assertEqual(self.parse(), [importer.parse_link(HOPPING.replace("40000-40010", "40000"))])

    def test_public_key_pin_and_custom_roots_are_not_leaf_pins(self):
        pin = self.tls.pop("certificate_sha256")
        for field, value in (("certificate_public_key_sha256", pin), ("certificate", ["fixture-ca"]),
                             ("certificate_path", "/fixture/ca.pem")):
            with self.subTest(field=field):
                self.tls[field] = value
                with self.assertRaisesRegex(importer.ProfileError, rf"\.tls\.{field}") as caught:
                    self.parse()
                self.assertNotIn("fixture", str(caught.exception))
                del self.tls[field]
        self.tls["insecure"] = True
        with self.assertRaisesRegex(importer.ProfileError, r"\.tls\.certificate_sha256"):
            self.parse()

    def test_requires_one_canonical_leaf_pin_and_matching_tls_options(self):
        good_pin, = self.tls["certificate_sha256"]
        for pins in ([], [good_pin, good_pin], [good_pin[:-2] + "9="], ["fixture-secret"], [True]):
            with self.subTest(pins=pins), self.assertRaisesRegex(importer.ProfileError, r"\.tls\.certificate_sha256"):
                self.tls["certificate_sha256"] = pins
                self.parse()
        self.tls["certificate_sha256"] = [good_pin]
        for key, value in (("enabled", False), ("insecure", "true"), ("server_name", ""), ("alpn", ["h2", "h3"])):
            with self.subTest(key=key), self.assertRaisesRegex(importer.ProfileError, rf"\.tls\.{key}"):
                self.parse({"outbounds": [{**self.outbound, "tls": {**self.tls, key: value}}]})

    def test_rejects_policy_and_unmapped_outbound_options(self):
        for field in ("route", "inbounds", "dns", "experimental"):
            with self.subTest(field=field), self.assertRaisesRegex(importer.ProfileError, rf"profiles\[1\]\.{field}"):
                self.parse({**self.profile, field: {}})
        for field in ("detour", "up_mbps", "server_ports", "network", "realm"):
            with self.subTest(field=field), self.assertRaisesRegex(importer.ProfileError, rf"outbounds\[0\]\.{field}"):
                self.outbound[field] = "fixture"
                self.parse()
            del self.outbound[field]
        for field, value in (("type", "trojan"), ("server_port", True), ("obfs", {"type": "gecko", "password": "secret"})):
            with self.subTest(field=field), self.assertRaisesRegex(importer.ProfileError, rf"outbounds\[0\]\.{field}"):
                self.parse({"outbounds": [{**self.outbound, field: value}]})
        with self.assertRaisesRegex(importer.ProfileError, r"profiles\[1\]\.outbounds:"):
            self.parse({"outbounds": [self.outbound, self.outbound]})

    def test_vless_xudp_default_and_plain_udp_are_preserved(self):
        profile = json.loads(SING_BOX_VLESS)
        outbound = profile["outbounds"][0]
        expected = importer.parse_link(REALITY)
        for fields, encoding in (({}, "xudp"), ({"packet_encoding": None}, "xudp"),
                                 ({"packet_encoding": "xudp"}, "xudp"),
                                 ({"flow": "", "packet_encoding": ""}, "plain")):
            with self.subTest(fields=fields):
                endpoint, = self.parse({"outbounds": [{**outbound, **fields}]})
                options = {**expected.options, "packet_encoding": encoding}
                if encoding == "plain":
                    options["flow"] = "none"
                self.assertEqual(endpoint.options, options)
                self.assertEqual(endpoint.secrets, expected.secrets)

    def test_vless_does_not_discard_transport_or_udp_policy(self):
        outbound, = json.loads(SING_BOX_VLESS)["outbounds"]
        for field, value in (("packet_encoding", "packetaddr"), ("packet_encoding", ""),
                             ("network", "tcp"), ("transport", {"type": "ws"}),
                             ("flow", "xtls-rprx-vision-udp443")):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(importer.ProfileError, rf"\.{field}:"):
                self.parse({"outbounds": [{**outbound, field: value}]})


@unittest.skipUnless(os.environ.get("LC_TUNNEL_HY1"), "requires the two Linux check-config builds")
class ProfilePreparationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name) / "prepared"

    def cli(self, data=FEED, binary="LC_TUNNEL_HY1", output=True, encoding="uri"):
        args = [sys.executable, str(importer.__file__), "--binary", os.environ[binary], "--format", encoding]
        if output:
            args += ["--output", str(self.output)]
        return subprocess.run(args, input=data, capture_output=True, timeout=20)

    def test_native_preflight_and_private_bundle(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"Validated 3 profile(s)\n")
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        for path in self.output.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
        manifest_text = (self.output / "profile.json").read_text()
        manifest = json.loads(manifest_text)
        self.assertEqual(manifest["schema"], 1)
        expected = manifest["profiles"][2]["credentials"]["obfs"]
        self.assertEqual((self.output / expected).read_text(), "fixture+word\n")
        for secret in ("fixture+word", "fixture+user", "00000000-0000-4000"):
            self.assertNotIn(secret, manifest_text)
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual((self.output / "profile.json").read_text(), manifest_text)

    def test_unsupported_plane_cannot_publish_part_of_the_list(self):
        result = self.cli(binary="LC_TUNNEL_HY0")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"profiles[2].engine", result.stderr)
        self.assertNotIn(b"fixture", result.stderr + result.stdout)
        self.assertFalse(self.output.exists())

    def test_invalid_link_cannot_publish_part_of_the_list(self):
        result = self.cli(FEED + b"\ntrojan://credential@node.example:443")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"profiles[4].uri.scheme", result.stderr)
        self.assertNotIn(b"credential", result.stderr + result.stdout)
        self.assertFalse(self.output.exists())

    def test_check_only_keeps_no_bundle(self):
        self.assertEqual(self.cli(output=False).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_xray_outbound_runs_real_preflight_on_reality_only_build(self):
        result = self.cli(XRAY, binary="LC_TUNNEL_HY0", encoding="xray-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.output / "profile.json").read_text())
        self.assertEqual(manifest["profiles"][0]["options"], importer.parse_link(REALITY).options)
        self.assertEqual(manifest["profiles"][0]["credentials"], {"uuid": "001-uuid"})

    def test_xray_xhttp_is_passed_to_native_preflight(self):
        profile = json.loads(XRAY)
        stream = profile["outbounds"][0]["streamSettings"]
        stream.update(network="xhttp", xhttpSettings={"mode": "stream-one", "path": "/fixture"})
        del stream["tcpSettings"]
        del profile["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"]
        result = self.cli(json.dumps([json.loads(XRAY), profile]).encode(),
                          binary="LC_TUNNEL_HY0", encoding="xray-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        raw, xhttp = json.loads((self.output / "profile.json").read_text())["profiles"]
        self.assertNotIn("xhttp_path", raw["options"])
        self.assertEqual(xhttp["options"]["xhttp_path"], "/fixture")
        self.assertEqual(xhttp["options"]["flow"], "none")

    def test_xray_cannot_publish_first_profile_if_second_has_routing(self):
        profile = json.loads(XRAY)
        feed = json.dumps([profile, {**profile, "routing": {"rules": []}}]).encode()
        result = self.cli(feed, encoding="xray-json")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"profiles[2].routing", result.stderr)
        self.assertFalse(self.output.exists())

    def test_sing_box_hysteria_preflight_requires_the_matching_build(self):
        result = self.cli(SING_BOX, binary="LC_TUNNEL_HY0", encoding="sing-box-json")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"profiles[1].engine", result.stderr)
        self.assertFalse(self.output.exists())
        result = self.cli(SING_BOX, encoding="sing-box-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        entry, = json.loads((self.output / "profile.json").read_text())["profiles"]
        self.assertEqual(entry["options"], importer.parse_link(HYSTERIA).options)
        self.assertEqual((self.output / entry["credentials"]["auth"]).read_text(),
                         importer.parse_link(HYSTERIA).secrets["auth"] + "\n")

    def test_sing_box_vless_udp_materializes_on_reality_only_build(self):
        profile = json.loads(SING_BOX_VLESS)
        plain = json.loads(SING_BOX_VLESS)
        plain["outbounds"][0].update(flow="", packet_encoding="")
        result = self.cli(json.dumps([profile, plain]).encode(), binary="LC_TUNNEL_HY0", encoding="sing-box-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        first, second = json.loads((self.output / "profile.json").read_text())["profiles"]
        self.assertEqual(first["options"]["packet_encoding"], "xudp")
        self.assertEqual(second["options"]["packet_encoding"], "plain")
