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
