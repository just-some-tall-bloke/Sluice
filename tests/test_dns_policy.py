import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import unittest

import dns.message
import dns.rrset

from sluice.dns_policy import DestinationCache, answer_addresses


class DNSPolicyTests(unittest.TestCase):
    def test_cname_ttl_limits_address_lease_and_glue_is_ignored(self):
        query = dns.message.make_query('video.example.invalid', 'A')
        response = dns.message.make_response(query)
        response.answer += [dns.rrset.from_text('video.example.invalid', 12, 'IN', 'CNAME', 'cdn.example.invalid.'),
                            dns.rrset.from_text('cdn.example.invalid', 60, 'IN', 'A', '198.18.0.1'),
                            dns.rrset.from_text('unrelated.example.invalid', 100, 'IN', 'A', '198.18.0.2')]
        _, addresses = answer_addresses(response, query.question[0].name)
        self.assertEqual(addresses, [{'address': '198.18.0.1', 'ttl': 12}])

    def test_https_address_hints_are_classified(self):
        query = dns.message.make_query('video.example.invalid', 'HTTPS')
        response = dns.message.make_response(query)
        response.answer += [dns.rrset.from_text('video.example.invalid', 25, 'IN', 'HTTPS',
                                                '1 . alpn="h3,h2" ipv4hint=198.18.0.1 ipv6hint=2001:db8::1')]
        _, addresses = answer_addresses(response, query.question[0].name)
        self.assertEqual({entry['address'] for entry in addresses}, {'198.18.0.1', '2001:db8::1'})

    def test_zero_ttl_is_short_grace_and_refresh_deduplicates(self):
        cache = DestinationCache()
        cache.learn('1111111111111111', '192.168.50.2', '198.18.0.1', 0)
        cache.learn('1111111111111111', '192.168.50.2', '198.18.0.1', 30)
        self.assertEqual(len(cache.snapshot()['1111111111111111']), 1)


if __name__ == '__main__':
    unittest.main()
