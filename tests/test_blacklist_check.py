import unittest
from checks.blacklist_check import check_blacklist


class TestBlacklistCheck(unittest.TestCase):

    def test_blacklisted_domain_dangerous(self):
        result = check_blacklist("https://known-phishing-site.com/login")
        self.assertEqual(result["status"], "DANGEROUS")

    def test_safe_domain_ok(self):
        result = check_blacklist("https://google.com")
        self.assertEqual(result["status"], "OK")

    def test_blacklisted_with_www(self):
        result = check_blacklist("https://www.known-phishing-site.com")
        self.assertEqual(result["status"], "DANGEROUS")

    def test_paypal_lookalike_blacklisted(self):
        result = check_blacklist("https://paypa1.com/login")
        self.assertEqual(result["status"], "DANGEROUS")


if __name__ == "__main__":
    unittest.main()
