import unittest

from src.data.netdetect.data import normalizer as n
from src.data.netdetect.data.normalizer import FieldError


class TimestampTests(unittest.TestCase):
    def test_iso_formats_are_normalized(self):
        self.assertEqual(n.normalize_timestamp("2026-09-21T14:30:05"), "2026-09-21T14:30:05")
        self.assertEqual(n.normalize_timestamp("2026-09-21 14:30:05"), "2026-09-21T14:30:05")
        self.assertEqual(n.normalize_timestamp("2026-09-21T14:30:05.987"), "2026-09-21T14:30:05")

    def test_timezone_is_converted_to_utc(self):
        self.assertEqual(n.normalize_timestamp("2026-09-21T14:30:05Z"), "2026-09-21T14:30:05")
        self.assertEqual(n.normalize_timestamp("2026-09-21T10:30:05-04:00"), "2026-09-21T14:30:05")

    def test_slash_formats_are_month_first(self):
        self.assertEqual(n.normalize_timestamp("09/21/2026 14:30:05"), "2026-09-21T14:30:05")
        self.assertEqual(n.normalize_timestamp("09/02/2026 01:05 "), "2026-09-02T01:05:00")

    def test_bad_timestamps_rejected(self):
        for bad in ("", "   ", None, "yesterday", "2026-13-45T00:00:00", "21/09/2026 10:00:00"):
            with self.subTest(bad=bad):
                with self.assertRaises(FieldError):
                    n.normalize_timestamp(bad)


class IpTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(n.normalize_ip(" 10.0.0.1 ", "source_ip"), "10.0.0.1")
        self.assertEqual(n.normalize_ip("2001:0DB8:0:0:0:0:0:1", "source_ip"), "2001:db8::1")

    def test_invalid(self):
        for bad in ("", None, "256.1.1.1", "10.0.0", "abc", "10.0.0.1/24", "1.2.3.4.5"):
            with self.subTest(bad=bad):
                with self.assertRaises(FieldError) as ctx:
                    n.normalize_ip(bad, "destination_ip")
                self.assertEqual(ctx.exception.field, "destination_ip")


class PortTests(unittest.TestCase):
    def test_valid_range(self):
        self.assertEqual(n.normalize_port("0", "p"), 0)
        self.assertEqual(n.normalize_port(" 443 ", "p"), 443)
        self.assertEqual(n.normalize_port("65535", "p"), 65535)

    def test_invalid(self):
        for bad in ("65536", "-1", "80.0", "http", "", None, "٣٣"):
            with self.subTest(bad=bad):
                with self.assertRaises(FieldError):
                    n.normalize_port(bad, "p")

    def test_blank_allowed_when_requested(self):
        self.assertIsNone(n.normalize_port("", "p", allow_blank=True))
        with self.assertRaises(FieldError):
            n.normalize_port("abc", "p", allow_blank=True)


class ChoiceTests(unittest.TestCase):
    def test_protocol(self):
        self.assertEqual(n.normalize_protocol(" tcp "), "TCP")
        with self.assertRaises(FieldError):
            n.normalize_protocol("tcp; DROP TABLE")
        with self.assertRaises(FieldError):
            n.normalize_protocol("")

    def test_event_type_and_aliases(self):
        self.assertEqual(n.normalize_event_type("connection"), "CONNECTION")
        self.assertEqual(n.normalize_event_type("auth"), "AUTHENTICATION")
        self.assertEqual(n.normalize_event_type("data transfer"), "DATA_TRANSFER")
        with self.assertRaises(FieldError):
            n.normalize_event_type("teleport")

    def test_status_and_aliases(self):
        self.assertEqual(n.normalize_status("ok"), "SUCCESS")
        self.assertEqual(n.normalize_status("Failed"), "FAILURE")
        self.assertEqual(n.normalize_status("refused"), "DENIED")
        self.assertEqual(n.normalize_status("timed out"), "TIMEOUT")
        with self.assertRaises(FieldError):
            n.normalize_status("maybe")

    def test_text(self):
        self.assertIsNone(n.normalize_text("  "))
        self.assertIsNone(n.normalize_text(None))
        self.assertEqual(n.normalize_text(" hi "), "hi")
        self.assertEqual(len(n.normalize_text("x" * 5000)), 1000)


if __name__ == "__main__":
    unittest.main()
