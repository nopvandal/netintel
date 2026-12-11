"""Offline regressions for blocklist answer decoding, feed validation and the check --net feed probe."""
import contextlib
import io
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import netintel as n

FEODO_TITLE = ("################################################################\n"
               "# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #\n"
               "# Last updated: 2026-03-04 14:28:39 UTC                        #\n"
               "################################################################\n#\n# DstIP\n")


def feodo(*ips, count=None):
    """The published ipblocklist.txt layout: title block, one IP per line, '# END <n> entries'."""
    return FEODO_TITLE + "".join(f"{ip}\n" for ip in ips) + f"# END {len(ips) if count is None else count} entries\n"


DROP_V4 = '{"cidr":"198.51.100.0/24","sblid":"SBL1"}\n{"type":"metadata","timestamp":1}\n'


def dnsbl_client(answers):
    client = Mock()
    client.dns_values.return_value = answers
    return client


def grep_lines(function, *args):
    out = n.GrepOutput("test")
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        function(out, *args)
    return buffer.getvalue()


class DnsblAnswerTests(unittest.TestCase):
    def test_answers_outside_return_codes_are_unknown_not_listings(self):
        for answers, kwargs in [(["10.0.0.1"], {"codes": n.ZEN_CODES}), (["203.0.113.72"], {"bitmask": n.SURBL_BITS}),
                                (["127.0.1.8"], {"bitmask": n.SURBL_BITS}), (["127.0.0.1"], {"codes": n.ZEN_CODES}),
                                (["not-an-address"], {"bitmask": n.SURBL_BITS})]:
            with self.subTest(answers=answers):
                listed, meanings = n.decode_dnsbl(answers, **kwargs)
                self.assertIsNone(listed)
                self.assertFalse(set(meanings) & set(n.SURBL_BITS.values()), "no category from an unexpected answer")

    def test_unexpected_answer_is_unknown_and_not_called_refused(self):
        result = n.attempt(n.dnsbl_ip, dnsbl_client(["10.0.0.1"]), "192.0.2.1", "zen.spamhaus.org", n.ZEN_CODES)
        line = grep_lines(n.dnsbl_row, "spamhaus-zen", "Spamhaus ZEN", result)
        self.assertIn("\tunknown\t", line)
        self.assertNotIn("refused", line.split("\t")[3])

    def test_dbl_ip_query_error_is_a_refusal_not_a_listing(self):
        data = n.dnsbl_domain(dnsbl_client(["127.0.1.255"]), "example.com", "dbl.spamhaus.org",
                              codes=n.DBL_CODES, errors=n.DBL_ERRORS)
        self.assertIsNone(data["listed"])
        line = grep_lines(n.dnsbl_row, "spamhaus-dbl", "Spamhaus DBL", n.Result(data))
        self.assertIn("\trefused\t", line)

    def test_documented_codes_still_list(self):
        self.assertEqual(n.decode_dnsbl(["127.0.1.4"], codes=n.DBL_CODES, errors=n.DBL_ERRORS), (True, ["phishing domain"]))
        self.assertEqual(n.decode_dnsbl(["127.0.0.4"], codes=n.ZEN_CODES)[0], True)
        self.assertEqual(n.decode_dnsbl(["127.0.0.72"], bitmask=n.SURBL_BITS), (True, ["PH: phishing", "ABUSE: spam or abuse"]))


class FeedValidationTests(unittest.TestCase):
    def test_text_that_is_not_the_feodo_layout_is_rejected(self):
        for text in ["Feodo Tracker: rate limit exceeded, try later\n", "# Feodo Tracker service unavailable\n",
                     "# Feodo Tracker\n203.0.113.66\n", "203.0.113.66\n",
                     FEODO_TITLE + "203.0.113.66\n",                       # no END line: cut off
                     feodo("203.0.113.66", count=2),                        # END count disagrees
                     feodo("203.0.113.66") + "203.0.113.67\n",              # data after END
                     feodo("203.0.113.66", "quota exceeded"),
                     "# Feodo Tracker service unavailable\n# END 0 entries\n"]:
            with self.subTest(text=text):
                self.assertIsNone(n.parse_feed("feodo_c2", text)[0])

    def test_published_feodo_layout_including_an_empty_list_is_accepted(self):
        self.assertEqual(n.parse_feed("feodo_c2", feodo()), (set(), None))
        self.assertEqual(n.parse_feed("feodo_c2", feodo("203.0.113.66", "198.51.100.7")),
                         ({"203.0.113.66", "198.51.100.7"}, None))

    def test_short_body_gets_no_free_garbage_line(self):
        for key, text in [("tor_exits", "Service Unavailable\n192.0.2.1\n"),
                          ("spamhaus_drop_v4", '{"error":"quota"}\n{"cidr":"198.51.100.0/24"}\n'),
                          ("spamhaus_asndrop", '{"message":"try later"}\n{"asn":64496}\n')]:
            with self.subTest(key=key):
                entries, problem = n.parse_feed(key, text)
                self.assertIsNone(entries)
                self.assertTrue(problem)

    def test_spamhaus_metadata_trailer_is_accepted(self):
        entries, problem = n.parse_feed("spamhaus_drop_v4", DROP_V4)
        self.assertIsNone(problem)
        self.assertEqual([str(network) for network, _ in entries], ["198.51.100.0/24"])

    def test_error_body_keeps_cached_feed_and_marks_it_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "feodo_c2.txt"
            good = feodo("203.0.113.66")
            path.write_text(good)
            client = Mock()
            client.http.return_value = "# Feodo Tracker service unavailable\n"
            entry = n.Feeds(client, directory, 0, refresh=True).load("feodo_c2")
            self.assertEqual(path.read_text(), good)
            self.assertEqual(entry["data"], {"203.0.113.66"})
            self.assertTrue(entry["warning"])

    def test_error_body_without_cache_is_a_failure_not_a_clean_feed(self):
        with tempfile.TemporaryDirectory() as directory:
            client = Mock()
            client.http.return_value = "# Feodo Tracker service unavailable\n"
            with self.assertRaises(n.UpstreamError):
                n.Feeds(client, directory, 0).load("feodo_c2")
            self.assertFalse((Path(directory) / "feodo_c2.txt").exists())


class CheckNetFeedProbeTests(unittest.TestCase):
    def run_check(self, directory, http):
        client = Mock(timeout=5, resolver_label="test resolver over UDP")
        client.dns_values.side_effect = n.UpstreamError("dns blocked")
        for name in ("network", "rdap", "peering", "doh_json"):
            getattr(client, name).side_effect = n.UpstreamError(f"{name} blocked")
        client.http.side_effect = http
        feeds = n.Feeds(client, directory, 86400)
        out = n.GrepOutput("netintel")
        ctx = SimpleNamespace(args=SimpleNamespace(net=True), client=client, feeds=feeds, out=out)
        buffer = io.StringIO()
        with patch.object(n, "tcp_probe", side_effect=n.UpstreamError("tcp blocked")), \
                patch.object(n, "interception_probe", side_effect=n.UpstreamError("probe blocked")), \
                contextlib.redirect_stdout(buffer):
            n.cmd_check(ctx)
        feed = [line.split("\t") for line in buffer.getvalue().splitlines() if line.split("\t")[1:3] == ["connectivity", "feed"]]
        self.assertEqual(len(feed), 1)
        return feed[0], client

    def test_cached_feed_does_not_count_as_reachable(self):
        with tempfile.TemporaryDirectory() as directory:
            for age in ("fresh", "stale"):
                path = Path(directory) / "spamhaus_drop_v4.txt"
                path.write_text(DROP_V4)
                if age == "stale":
                    n.os.utime(path, (1, 1))
                with self.subTest(age=age):
                    row, client = self.run_check(directory, n.UpstreamError("http blocked"))
                    self.assertEqual(row[3], "failed")
                    client.http.assert_any_call(n.FEEDS["spamhaus_drop_v4"][0], raw=True)
                    self.assertEqual(path.read_text(), DROP_V4)

    def test_rejected_download_is_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            row, _ = self.run_check(directory, lambda url, **kwargs: '{"error":"quota exceeded"}\n')
            self.assertEqual(row[3], "failed")

    def test_live_download_is_reachable_and_leaves_cache_alone(self):
        with tempfile.TemporaryDirectory() as directory:
            row, client = self.run_check(directory, lambda url, **kwargs: DROP_V4)
            self.assertEqual(row[3], "reachable")
            self.assertEqual(n.feed_probe(client, "spamhaus_drop_v4"), 1)
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
