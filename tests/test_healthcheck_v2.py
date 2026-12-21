from __future__ import annotations
import argparse
import copy
import io
import socket
from contextlib import redirect_stdout
from types import SimpleNamespace
import unittest
from unittest import mock

from test_schema_v2 import profile
import addressing
import healthcheck_v2 as checks


class TransportTests(unittest.TestCase):
    def test_upstream_get_preserves_host_and_connect_checks_each_ip(self):
        host = "probe.example.org"
        ips = ["192.0.2.1", "192.0.2.2"]
        targets = [addressing.ResolvedAddress("ipv4", ip) for ip in ips]
        for protocol in ("http", "https", "socks5"):
            upstream = dict(type=protocol, host="192.0.2.4", port=8080, tls_server_name="parent.example.org")
            probe = dict(http_host=host, expected_ips=["192.0.2.3"])
            data = dict(upstreams={"test": upstream}, probes={"egress": {"test": {"ipv4": probe}}})
            rows = []
            with self.subTest(protocol=protocol), mock.patch.object(addressing, "resolve", return_value=targets), \
                 mock.patch("upstream_resolution.resolve_parent", return_value=upstream["host"]), \
                 mock.patch.object(checks, "tls_probe", return_value="verified"), \
                 mock.patch.object(checks, "forwarding", return_value="192.0.2.3") as forward, \
                 redirect_stdout(io.StringIO()):
                checks.upstream_checks(data, SimpleNamespace(endpoint=None), rows, 5)
                self.assertTrue(all(r["status"] == "PASS" for r in rows))
                expected = [] if protocol == "socks5" else [(host, host, False)]
                expected.extend((ip, host, protocol != "socks5") for ip in ips)
                self.assertEqual([(c.args[5], c.args[7], c.kwargs["connect"])
                                  for c in forward.call_args_list], expected)
                for row in rows:
                    if row["check"] == "http_get":
                        self.assertEqual(row["target_host"], host)
                        self.assertNotIn("target_ip", row)

    def test_absolute_get_uses_matching_authority_and_keeps_403_failure(self):
        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        with mock.patch.object(checks.wire, "open_proxy_connection", return_value=sock), \
             mock.patch.object(checks.wire, "read_http_response", return_value=("HTTP/1.1 403 Forbidden", b"")):
            with self.assertRaisesRegex(ValueError, "403"):
                checks.forwarding("http", "192.0.2.1", 8080, None, None, "probe.example.org", 80,
                                  "probe.example.org", 5)
            self.assertTrue(sock.sendall.call_args.args[0].startswith(
                b"GET http://probe.example.org:80/ HTTP/1.1\r\nHost: probe.example.org:80\r\n"))

    def test_shared_direct_route_uses_each_listener_outbound_policy(self):
        probes = {"ipv4": {"http_host": "v4.example.org"}, "ipv6": {"http_host": "v6.example.org"}}
        data = {"probes": {"egress": {"direct": probes}}}
        listener = {"parent": "direct", "accept_families": ["ipv4"]}
        for policy, expected in [(None, ["ipv4"]), ("ipv4", ["ipv4"]), ("ipv6", ["ipv6"]),
                                 ("prefer_ipv4", list(probes)), ("prefer_ipv6", list(probes))]:
            if policy:
                listener["outbound"] = {"family": policy}
            self.assertEqual(checks.listener_probes(data, listener), [(f, probes[f]) for f in expected])
        self.assertEqual(len(probes), 2)

    def test_progress_is_printed_before_probe_and_result_before_final_report(self):
        results = []
        with redirect_stdout(io.StringIO()) as output:
            def probe():
                self.assertIn("RUN  https ipv6 tls_handshake", output.getvalue())
                self.assertNotIn("PASS", output.getvalue())
                return "verified"
            checks.check(results, {"id": "https"}, "tls_handshake", probe,
                         dict(address_family="ipv6", resolved_ip="::1"))
            self.assertIn("PASS https ipv6 tls_handshake verified", output.getvalue())
            checks.report(results, SimpleNamespace(scope="e2e", json=None))
            self.assertEqual(output.getvalue().count("PASS https ipv6 tls_handshake verified"), 1)
            self.assertIn("SUMMARY", output.getvalue())

    def test_progress_and_result_are_flushed(self):
        with mock.patch('builtins.print') as printed:
            checks.check([], {"id": "test"}, "tcp", lambda: "ok", {})
        self.assertEqual(printed.call_count, 2)
        self.assertTrue(all(call.kwargs.get('flush') is True for call in printed.call_args_list))

    def test_socks_deferred_auth_requires_connect_denial(self):
        for wrong in (False, True):
            responses = ([b"\x05\x02", b"\x01\x00"] if wrong else [b"\x05\x00"])
            responses += [b"\x05\x02\x00\x01", b"\x00" * 4, b"\x00" * 2]
            sock = mock.MagicMock()
            sock.__enter__.return_value = sock
            sock.recv.side_effect = responses
            with self.subTest(wrong=wrong), mock.patch.object(checks.wire, "open_proxy_connection", return_value=sock):
                self.assertIn("rejected", checks.auth_rejected("socks5", "127.0.0.1", 1080, 1, wrong=wrong, tls={}))
            self.assertTrue(sock.sendall.call_args.args[0].startswith(b"\x05\x01\x00\x01"))

    def test_socks_success_or_network_error_is_not_auth_denial(self):
        for status in (0, 1, 3, 4, 5, 7, 8):
            sock = mock.MagicMock(); sock.__enter__.return_value = sock
            sock.recv.side_effect = [b"\x05\x02", b"\x01\x00", bytes([5, status, 0, 1])]
            with self.subTest(status=status), mock.patch.object(checks.wire, "open_proxy_connection", return_value=sock):
                with self.assertRaisesRegex(ValueError, "CONNECT"):
                    checks.auth_rejected("socks5", "127.0.0.1", 1080, 1, wrong=True, tls={})

    def test_socks_immediate_auth_rejection_remains_supported(self):
        for responses in ([b"\x05\xff"], [b"\x05\x02", b"\x01\x01"]):
            sock = mock.MagicMock(); sock.__enter__.return_value = sock; sock.recv.side_effect = responses
            with mock.patch.object(checks.wire, "open_proxy_connection", return_value=sock):
                self.assertIn("rejected", checks.auth_rejected("socks5", "127.0.0.1", 1080, 1, wrong=True, tls={}))
            self.assertFalse(any(call.args[0].startswith(b"\x05\x01\x00\x01") for call in sock.sendall.call_args_list))

    def test_vm_dualstack_checks_both_loopbacks_without_dns(self):
        data = profile()
        with mock.patch.object(addressing, "resolve") as lookup:
            ips = checks.transport_addresses(data, data["listeners"][0], "vm")
        self.assertEqual([ip.ip for ip in ips], ["127.0.0.1", "::1"])
        lookup.assert_not_called()

    def test_dns_e2e_checks_all_required_families_and_never_rewrites_tls_identity(self):
        data = profile(); listener = data["listeners"][0]
        with mock.patch.object(addressing, "resolve", return_value=(addressing.ResolvedAddress("ipv6", "2001:db8::1"),)) as lookup:
            checks.transport_addresses(data, listener, "e2e")
        lookup.assert_called_once_with("proxy.example.test", 28443, ["ipv4", "ipv6"])
        self.assertEqual(checks.tls_options(data, listener, "e2e", None), dict(tls_server_name="proxy.example.test", ca_file=None))

    def test_staging_and_managed_e2e_require_explicit_client_trust(self):
        for mode in ("managed", "acme"):
            data = profile(); cert = data["tls"]["certificates"]["dns"]
            cert["mode"] = mode
            cert["acme"]["environment"] = "staging"
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "proxy-ca-file"):
                checks.tls_options(data, data["listeners"][0], "e2e", None)

    def test_socks_literal_address_framing_does_not_send_ipv6_as_hostname(self):
        sock = mock.Mock()
        with mock.patch.object(checks.wire, "read_socks_reply"):
            checks.socks_connect(sock, "::1", 80)
        self.assertEqual(sock.sendall.call_args.args[0], b"\x05\x01\x00\x04" + b"\x00" * 15 + b"\x01\x00\x50")

    def test_failure_in_one_family_makes_overall_report_fail(self):
        data = profile()
        args = SimpleNamespace(endpoint=None, proxy_ca_file=None, scope="e2e", timeout=1, tls_gate_only=True, json=None, skip_upstreams=True)
        addresses = (addressing.ResolvedAddress("ipv4", "192.0.2.1"), addressing.ResolvedAddress("ipv6", "2001:db8::1"))
        with mock.patch.object(checks, "transport_addresses", return_value=addresses), \
             mock.patch.object(checks, "tls_probe", side_effect=["v4 valid", ConnectionError("v6 broken")]), \
             mock.patch.object(checks.wire, "plaintext_proxy_rejected", return_value="rejected"), \
             redirect_stdout(io.StringIO()) as output:
            status = checks.run(data, args, argparse.ArgumentParser())
        self.assertEqual(status, 1)
        self.assertIn("ipv6", output.getvalue())
        self.assertIn("v6 broken", output.getvalue())

    def test_egress_compare_is_independent_of_transport_and_records_family(self):
        results = []
        checks.check(results, profile()["listeners"][0], "http_connect", lambda: "192.0.2.1",
                     dict(address_family="ipv6", egress_family="ipv4"), ["192.0.2.1"])
        self.assertEqual(results[0]["status"], "PASS")
        self.assertEqual(results[0]["address_family"], "ipv6")
        self.assertEqual(results[0]["actual_egress"], "192.0.2.1")
        checks.check(results, profile()["listeners"][0], "http_connect", lambda: "192.0.2.2", {}, ["192.0.2.1"])
        self.assertEqual(results[1]["status"], "FAIL")
