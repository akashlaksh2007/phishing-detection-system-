import unittest
from checks.ip_check import check_ip_url


class TestIPCheck(unittest.TestCase):

    def test_ip_url_flagged(self):
        result = check_ip_url("http://192.168.1.1/login")
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_normal_domain_ok(self):
        result = check_ip_url("https://google.com")
        self.assertEqual(result["status"], "OK")

    def test_another_ip(self):
        result = check_ip_url("http://10.0.0.1/admin")
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_domain_with_numbers_ok(self):
        result = check_ip_url("https://123movies.com")
        self.assertEqual(result["status"], "OK")


if __name__ == "__main__":
    unittest.main()
