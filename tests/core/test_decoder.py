"""Tests for the payload decoder (sigmadft -d)."""

import base64
import unittest

from sigmadft.core import decoder


def request(value, name="wp_meta"):
    return (f"http_request: GET /x.php?{name}={value} HTTP/1.1 from: 10.0.0.1 "
            "code: 200 user_agent: Mozilla/5.0")


def b64(text):
    return base64.b64encode(text.encode()).decode()


class DecoderTest(unittest.TestCase):

    def test_commands_are_decoded(self):
        for text in ('["whoami"]', '["cat", "/etc/passwd"]', '["w"]', "id; w", "echo é; id"):
            self.assertEqual(decoder.decode_payload(request(b64(text))), text)

    def test_php_base64_is_decoded(self):
        message = f"eval(base64_decode('{b64('system(id);')}'))"
        self.assertEqual(decoder.decode_payload(message), "system(id);")

    def test_unreadable_text_is_dropped(self):
        """Values of AIT santos (events 825, 844, 220) that only look like base64."""
        for name, value in (("ver", "71883072590656bf22c74c7b887df3dd"),
                            ("action", "dashboard-widgets"),
                            ("doing_wp_cron", "1642744522.0821399688720703125000")):
            message = request(value, name)
            self.assertIsNone(decoder.decode_payload(message))
            self.assertEqual(decoder.decode_message(message), message)

    def test_unreadable_php_text_is_dropped(self):
        encoded = base64.b64encode(b"\xff\x00 id \x01").decode()
        self.assertIsNone(decoder.decode_payload(f"base64_decode('{encoded}')"))

    def test_w_counts_only_as_a_command(self):
        for text in ("w", '["w", "-h"]', "true && w", "true || w", "$(w)", "`w`", 'system("w")', "x;w"):
            self.assertEqual(decoder.keyword_score(text), 1, text)
        for text in ("2023|QO4105|2025|1|W", '<w:wryyl kzyaf:w="x">', "W", "x -w y", "a&w=1"):
            self.assertEqual(decoder.keyword_score(text), 0, text)


if __name__ == "__main__":
    unittest.main()
