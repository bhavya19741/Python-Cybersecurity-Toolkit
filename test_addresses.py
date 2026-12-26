import unittest
from log_analyzer import event_addresses


class AddressTests(unittest.TestCase):
    def test_repeated_address(self):
        line = "login failed from 192.0.2.4 rhost=192.0.2.4"
        self.assertEqual(list(event_addresses(line)), ["192.0.2.4"])

    def test_invalid_octets(self):
        self.assertEqual(list(event_addresses("999.1.2.3 192.0.2.256")), [])

    def test_distinct_addresses(self):
        line = "src=192.0.2.1:443 via 198.51.100.8"
        self.assertEqual(list(event_addresses(line)), ["192.0.2.1", "198.51.100.8"])

    def test_bracketed_ipv6(self):
        line = "from [2001:db8::1]:443 via 2001:0db8::1"
        self.assertEqual(list(event_addresses(line)), ["2001:db8::1"])

    def test_mapped_deduplication(self):
        self.assertEqual(list(event_addresses("::ffff:192.0.2.1 192.0.2.1")), ["192.0.2.1"])

    def test_sentence_end(self):
        self.assertEqual(list(event_addresses("from 192.0.2.1. via 2001:db8::1.")),
                         ["192.0.2.1", "2001:db8::1"])

    def test_port_bounds(self):
        self.assertEqual(list(event_addresses("192.0.2.1:65536 192.0.2.2:65535.")), ["192.0.2.2"])

    def test_invalid_bracketed_endpoint(self):
        for token in ("[::1]:65536", "[::1]:abc", "[::1]:123456", "[2001:db8::1"):
            self.assertEqual(list(event_addresses(token)), [])
        self.assertEqual(list(event_addresses("[2001:db8::1]:443 via 192.0.2.3")),
                         ["2001:db8::1", "192.0.2.3"])
