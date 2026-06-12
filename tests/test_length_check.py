import unittest
from checks.length_check import check_url_length


class TestLengthCheck(unittest.TestCase):

    def test_short_url_ok(self):
        result = check_url_length("https://google.com")
        self.assertEqual(result["status"], "OK")

    def test_long_url_suspicious(self):
        long_url = "https://example.com/" + "a" * 80
        result = check_url_length(long_url)
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_exactly_75_chars_ok(self):
        url = "https://example.com/" + "a" * (75 - len("https://example.com/"))
        self.assertEqual(len(url), 75)
        result = check_url_length(url)
        self.assertEqual(result["status"], "OK")

    def test_76_chars_suspicious(self):
        url = "https://example.com/" + "a" * (76 - len("https://example.com/"))
        self.assertEqual(len(url), 76)
        result = check_url_length(url)
        self.assertEqual(result["status"], "SUSPICIOUS")


if __name__ == "__main__":
    unittest.main()
