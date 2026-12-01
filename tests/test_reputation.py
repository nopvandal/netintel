"""Reputation source semantics and consumer-visible output. No network access."""
import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import netintel as n
from test_netintel import FakeClient, rec, render


IP = "1.1.1.1"
EMPTY_ACTIVITY = {"count": None, "attacks": None, "mindate": None, "maxdate": None}


def view(function, *args):
    out = n.GrepOutput(IP)
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        state = function(out, *args)
        code = out.finish()
    return buffer.getvalue(), state, code


def host(**updates):
    return {"ip_str": IP, "ports": [443], "last_update": "2026-11-30T12:00:00",
            "vulns": ["CVE-2026-1234"], "tags": ["vpn"], "hostnames": ["one.example"],
            "org": "Example", "asn": "AS13335", **updates}


class ReputationSourceTests(unittest.TestCase):
    def test_spamhaus_dqs_queries_and_credential_free_results(self):
        key = "a" * 26
        for target, dataset, code in ((IP, "zen", "127.0.0.2"),
                                      ("2606:4700:4700::1111", "zen", "127.0.0.4"),
                                      ("example.com", "dbl", "127.0.1.4")):
            with self.subTest(target=target), patch.dict("os.environ", {"SPAMHAUS_DQS_KEY": key}, clear=True):
                client = Mock()
                client.dns_values.return_value = [code]
                result = n.spamhaus(client, target, dataset)
                zone = f"{key}.{dataset}.dq.spamhaus.net"
                query = n.dnsbl_query_name(target, zone) if dataset == "zen" else f"{target}.{zone}"
                client.dns_values.assert_called_once_with(query, "A")
                self.assertTrue(result["listed"])
                self.assertEqual(result["access"], "DQS")
                self.assertNotIn(key, repr(result))

    def test_spamhaus_redacts_repeated_case_insensitive_dns_errors(self):
        key = "Ab" * 13
        with patch.dict("os.environ", {"SPAMHAUS_DQS_KEY": key}, clear=True):
            client = Mock()
            client.dns_values.side_effect = n.UpstreamError(f"DNS {key}.zen.dq.spamhaus.net: {key.lower()} SERVFAIL")
            result = n.attempt(n.spamhaus, client, IP, "zen")
        self.assertFalse(result.ok)
        self.assertNotIn(key.lower(), result.error.lower())
        self.assertEqual(result.error.count("[redacted]"), 2)
        self.assertIn("SERVFAIL", result.error)

    def test_spamhaus_bad_key_is_not_sent_or_echoed(self):
        with patch.dict("os.environ", {"SPAMHAUS_DQS_KEY": "bad.key"}, clear=True):
            client = Mock()
            result = n.attempt(n.spamhaus, client, IP, "zen")
        self.assertFalse(result.ok)
        self.assertNotIn("bad.key", result.error)
        client.dns_values.assert_not_called()

    def test_spamhaus_mirror_refusal_remains_unknown_with_remedy(self):
        with patch.dict("os.environ", {}, clear=True):
            client = Mock()
            client.dns_values.return_value = ["127.255.255.254"]
            result = n.spamhaus(client, IP, "zen")
        text, state, code = view(n.dnsbl_row, "spamhaus-zen", "Spamhaus ZEN", n.Result(result))
        self.assertIsNone(result["listed"])
        self.assertEqual((state, code), ("error", 1))
        self.assertIn("SPAMHAUS_DQS_KEY", text)
        self.assertIn("refused", text)

    def test_greynoise_anonymous_and_keyed_and_no_data(self):
        for key in (None, "key"):
            with self.subTest(key=key):
                client = Mock()
                client.http.return_value = None
                result = n.greynoise(client, IP, key)
                client.http.assert_called_once_with(f"https://api.greynoise.io/v3/community/{IP}",
                                                    headers={"key": key} if key else None, missing_ok=True)
                text, state, code = view(n.greynoise_row, n.Result(result))
                self.assertEqual((state, code), ("info", 0))
                self.assertIn("not a safety verdict", text)

    def test_greynoise_scanning_and_known_services_are_independent(self):
        for noise in (False, True):
            for riot in (False, True):
                with self.subTest(noise=noise, riot=riot):
                    client = Mock()
                    client.http.return_value = {"noise": noise, "riot": riot, "classification": "malicious"}
                    data = n.greynoise(client, IP)
                    text, state, code = view(n.greynoise_row, n.Result(data))
                    self.assertEqual((state, code), ("bad", 0))
                    self.assertIn("scanner seen in last 90 days" if noise else "no scanner observation", text)
                    self.assertIn("known service (RIOT)" if riot else "not in known-service data", text)

    def test_greynoise_rejects_malformed_boolean_fields(self):
        for body in ({}, {"noise": 1, "riot": False}, {"noise": False, "riot": "false"}):
            with self.subTest(body=body):
                client = Mock()
                client.http.return_value = body
                self.assertFalse(n.attempt(n.greynoise, client, IP).ok)

    def test_http_failures_are_unknown_not_empty_data(self):
        for status in (401, 403, 429):
            for function, args, renderer in ((n.greynoise, (IP,), n.greynoise_row),
                                              (n.dshield, (IP,), n.dshield_row),
                                              (n.shodan_host, (IP, "secret"), n.shodan_row)):
                with self.subTest(status=status, source=function.__name__):
                    client = n.Client()
                    with patch.object(client, "fetch", side_effect=HTTPError("https://upstream/", status, "failure", {}, None)):
                        result = n.attempt(function, client, *args)
                    text, state, code = view(renderer, result)
                    self.assertEqual((state, code), ("error", 1))
                    self.assertIn(f"HTTP {status}", text)
                    self.assertNotIn("secret", text)

    def test_dshield_counts_dates_and_null_data(self):
        for count, attacks in (("42", "3"), (42, 3), (None, None), (0, 0)):
            with self.subTest(count=count):
                client = Mock()
                client.http.return_value = {"ip": {"number": IP, "count": count, "attacks": attacks,
                                                       "mindate": "2020-01-01", "maxdate": "2020-02-02"}}
                result = n.dshield(client, IP)
                text, state, code = view(n.dshield_row, n.Result(result))
                self.assertEqual(code, 0)
                self.assertIn("2020-01-01", text)
                self.assertIn("2020-02-02", text)
                self.assertIn("historical reports, not a blocklist", text)
                if count:
                    self.assertEqual((result["count"], result["attacks"], state), (42, 3, "warn"))
                    self.assertIn("42 reported packets", text)
                    self.assertIn("3 unique targets", text)
                else:
                    self.assertEqual(state, "info")
                    self.assertIn("no activity data", text)
                    if count is None:
                        self.assertIn("packet count unavailable", text)
                        self.assertNotIn("0 reported packets", text)

    def test_dshield_rejects_missing_invalid_counts_and_dates(self):
        for update in ({"count": True}, {"count": -1}, {"attacks": 0.5}, {"count": ""},
                       {"count": "-2"}, {"maxdate": "not-a-date"}, {"number": "8.8.8.8"}):
            with self.subTest(update=update):
                client = Mock()
                client.http.return_value = {"ip": {"number": IP, **EMPTY_ACTIVITY, **update}}
                self.assertFalse(n.attempt(n.dshield, client, IP).ok)
        client.http.return_value = {"ip": {"number": IP}}
        self.assertFalse(n.attempt(n.dshield, client, IP).ok)

    def test_shodan_keyed_metadata_and_not_found(self):
        client = Mock()
        client.http.return_value = host()
        data = n.shodan_host(client, IP, "secret")
        client.http.assert_called_once_with(f"https://api.shodan.io/shodan/host/{IP}",
                                            {"key": "secret", "minify": "true"}, missing_ok=True)
        self.assertEqual(data["last_update"], host()["last_update"])
        text, state, code = view(n.shodan_row, n.Result(data), "shodan-host", "Shodan Host")
        self.assertEqual((state, code), ("warn", 0))
        self.assertIn("potential CVE", text)
        self.assertIn("unverified", text)
        self.assertIn("2026-11-30", text)
        client.http.return_value = None
        result = n.shodan_host(client, IP, "secret")
        text, state, code = view(n.shodan_row, n.Result(result), "shodan-host", "Shodan Host")
        self.assertEqual((state, code), ("info", 0))
        self.assertIn("not evidence of closed ports or safety", text)

    def test_shodan_transport_errors_do_not_leak_query_keys(self):
        client = n.Client()
        with patch.object(client, "fetch", side_effect=n.UpstreamError(
                f"failed https://api.shodan.io/shodan/host/{IP}?key=secret&minify=true")):
            result = n.attempt(n.shodan_host, client, IP, "secret")
        self.assertFalse(result.ok)
        self.assertNotIn("secret", result.error)
        self.assertIn("[redacted]", result.error)

    def test_shodan_sources_reject_wrong_addresses_ports_and_metadata(self):
        for update in ({"ports": [True]}, {"ports": [0]}, {"ports": [65536]}, {"ports": "443"},
                       {"ports": ["443"]}, {"vulns": {}}, {"tags": "vpn"}):
            for function in (n.internetdb, n.shodan_host):
                with self.subTest(update=update, source=function.__name__):
                    client = Mock()
                    client.http.return_value = {"ip": IP, **host(**update)}
                    args = (client, IP) if function is n.internetdb else (client, IP, "secret")
                    self.assertFalse(n.attempt(function, *args).ok)
        for update in ({"ip_str": "8.8.8.8"}, {"last_update": "invalid"}):
            client.http.return_value = host(**update)
            self.assertFalse(n.attempt(n.shodan_host, client, IP, "secret").ok)
        client.http.return_value = {"ip": "8.8.8.8", "ports": [443]}
        self.assertFalse(n.attempt(n.internetdb, client, IP).ok)


class ReputationCommandTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict("os.environ", {}, clear=True))
        self.sources = {}
        for name, value in (("internetdb", {"found": False}), ("shodan_host", {"found": False}),
                            ("greynoise", {"observed": False}), ("dshield", dict(EMPTY_ACTIVITY)),
                            ("ipapi", {}), ("robtex_ip", {"names": []})):
            self.sources[name] = self.stack.enter_context(patch.object(n, name, return_value=value))
        self.feeds = Mock()
        self.feeds.check_ip.return_value = []

    def report(self, target=IP, grep=False, client=None):
        return render(n.cmd_reputation_ip, SimpleNamespace(target=target), client=client, feeds=self.feeds, grep=grep)

    def test_activity_and_scores_do_not_inflate_membership_counts(self):
        self.stack.enter_context(patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "key"}))
        self.stack.enter_context(patch.object(n, "abuseipdb", return_value={"abuseConfidenceScore": 90, "totalReports": 5}))
        self.sources["greynoise"].return_value = {"observed": True, "noise": True, "riot": True, "classification": "malicious"}
        self.sources["dshield"].return_value = {**EMPTY_ACTIVITY, "count": 12, "attacks": 3, "maxdate": "2020-01-01"}
        for grep in (False, True):
            with self.subTest(grep=grep):
                text, code = self.report(grep=grep)
                self.assertEqual(code, 0)
                self.assertIn("clean on all 2 checks that answered", text)
                self.assertIn("90% abuse confidence", text)
                self.assertIn("Internet scanner", text)
                self.assertIn("historical packet reports", text)
                self.assertIn("2020-01-01", text)
                self.assertNotIn("flagged by", text)

    def test_unknown_activity_is_partial_not_a_clean_vote(self):
        self.sources["greynoise"].side_effect = n.UpstreamError("HTTP 429 (rate limited)")
        self.sources["dshield"].side_effect = n.UpstreamError("timeout")
        text, code = self.report()
        self.assertEqual(code, 1)
        self.assertIn("clean on all 2 checks that answered", text)
        self.assertRegex(text, r"not checked\s+GreyNoise, SANS ISC / DShield")
        self.assertIn("rate limited", text)

    def test_shodan_sources_keep_results_and_grep_sections_separate(self):
        self.stack.enter_context(patch.dict("os.environ", {"SHODAN_API_KEY": "key"}))
        self.sources["internetdb"].return_value = n.shodan_metadata({"ip": IP, **host()}, IP, "InternetDB", "ip")
        self.sources["shodan_host"].return_value = {**self.sources["internetdb"].return_value,
                                                   "last_update": host()["last_update"], "org": "Example", "asn": "AS13335"}
        text, code = self.report(grep=True)
        self.assertEqual(code, 0)
        for section in ("shodan", "shodan-host"):
            self.assertIn(f"\t{section}\tports\t443", text)
            self.assertIn(f"\t{section}\tpotential-cves\tCVE-2026-1234", text)
        self.assertIn("1 potential CVE from service metadata", text)
        self.assertNotIn("2 potential CVEs from service metadata", text)
        self.assertIn("Shodan tags: vpn", text)
        self.assertIn("\tshodan-host\tupdated\t2026-11-30", text)
        self.assertIn("\tshodan-host\torganization\tExample", text)
        self.sources["shodan_host"].side_effect = n.UpstreamError("HTTP 403")
        text, code = self.report()
        self.assertEqual(code, 1)
        self.assertRegex(text, r"not checked\s+Shodan Host")
        self.assertIn("CVE-2026-1234", text)

    def test_shodan_host_metadata_survives_empty_scan_lists(self):
        self.stack.enter_context(patch.dict("os.environ", {"SHODAN_API_KEY": "key"}))
        self.sources["shodan_host"].return_value = {
            "found": True, "ports": [], "vulns": [], "cpes": [], "hostnames": [], "tags": [],
            "org": "Example", "asn": "AS13335", "last_update": "2026-11-30T12:00:00",
        }
        for grep in (False, True):
            with self.subTest(grep=grep):
                text, code = self.report(grep=grep)
                self.assertEqual(code, 0)
                if grep:
                    self.assertIn("\tshodan-host\torganization\tExample", text)
                    self.assertIn("\tshodan-host\tasn\tAS13335", text)
                    self.assertIn("\tshodan-host\tupdated\t2026-11-30", text)
                else:
                    self.assertRegex(text, r"organization\s+Example")
                    self.assertRegex(text, r"ASN\s+AS13335")

    def test_optional_keys_are_forwarded_and_missing_shodan_key_is_skipped(self):
        text, code = self.report()
        self.assertEqual(code, 0)
        self.assertRegex(text, r"Shodan Host\s+skipped\s+set SHODAN_API_KEY")
        self.assertEqual(self.sources["greynoise"].call_args.args[2], None)
        self.sources["shodan_host"].assert_not_called()
        self.stack.enter_context(patch.dict("os.environ", {"GREYNOISE_API_KEY": "grey", "SHODAN_API_KEY": "shod"}))
        text, code = self.report()
        self.assertEqual(code, 0)
        self.assertEqual(self.sources["greynoise"].call_args.args[2], "grey")
        self.assertEqual(self.sources["shodan_host"].call_args.args[2], "shod")
        self.assertNotIn("Shodan Host  skipped", text)

    def test_ipv6_skips_ipv4_sources_without_requests(self):
        text, code = self.report("2606:4700:4700::1111")
        self.assertEqual(code, 0)
        self.sources["greynoise"].assert_not_called()
        self.sources["dshield"].assert_not_called()
        self.assertRegex(text, r"GreyNoise\s+skipped\s+IPv4 only")
        self.assertRegex(text, r"SANS ISC / DShield\s+skipped\s+IPv4 only")

    def test_private_targets_only_keep_existing_bogon_dns_check(self):
        client = FakeClient()
        client.dns_values = Mock(return_value=[])
        for target in ("10.0.0.1", "::1"):
            with self.subTest(target=target):
                text, code = self.report(target, client=client)
                self.assertEqual(code, 0)
                self.assertIn("public reputation sources do not track it", text)
        for source in self.sources.values():
            source.assert_not_called()
        self.feeds.check_ip.assert_not_called()
        client.http.assert_not_called()
        self.assertEqual(client.dns_values.call_count, 2)
        self.assertTrue(all("fullbogons.cymru.com" in call.args[0] for call in client.dns_values.call_args_list))

    def test_dqs_is_used_by_the_domain_command(self):
        key = "a" * 26
        self.stack.enter_context(patch.dict("os.environ", {"SPAMHAUS_DQS_KEY": key}))
        for name in ("cloudflare_filter", "quad9_filter"):
            self.stack.enter_context(patch.object(n, name, return_value={"blocked": False, "filtered": {}, "unfiltered": {}}))
        self.stack.enter_context(patch.object(n, "robtex_domain", return_value={"records": []}))
        query = f"example.com.{key}.dbl.dq.spamhaus.net"
        client = FakeClient({(query, "A"): [rec(query, "A", "127.0.1.4")]})
        text, code = render(n.cmd_reputation_domain, SimpleNamespace(target="example.com", max_ips=16),
                            client=client, feeds=self.feeds)
        self.assertEqual(code, 0)
        self.assertRegex(text, r"Spamhaus DBL\s+listed\s+phishing domain")
        self.assertNotIn(key, text)


if __name__ == "__main__":
    unittest.main()
