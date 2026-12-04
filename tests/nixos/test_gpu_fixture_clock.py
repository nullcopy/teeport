import base64
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from gpu_fixture_clock import LINUX_MAX_SECONDS, certificate_intervals, historical_epoch


def epoch(year, month=1, day=1):
    return int(datetime(year, month, day, tzinfo=timezone.utc).timestamp())


class HistoricalClockTests(unittest.TestCase):
    def test_year_9999_expiry_uses_near_common_start(self):
        lower = epoch(2022, 3, 1)
        chosen = historical_epoch([(epoch(2020), epoch(9999)), (lower, epoch(9999))])
        self.assertEqual(chosen, lower + 3600)
        self.assertLess(chosen, LINUX_MAX_SECONDS)

    def test_short_interval_and_chain_intersection(self):
        lower = epoch(2022)
        self.assertEqual(historical_epoch([(lower, lower + 60), (lower + 20, lower + 40)]),
                         lower + 30)
        self.assertEqual(historical_epoch([(lower, lower + 1)]), lower)

    def test_invalid_intervals(self):
        for intervals in [[], [(10, 10)], [(11, 10)], [(10, 20), (21, 30)],
                          [(10, 20), (20, 30)], [(LINUX_MAX_SECONDS + 1, epoch(9999))]]:
            with self.subTest(intervals=intervals), self.assertRaises(ValueError):
                historical_epoch(intervals)

    def test_supported_range_is_intersected(self):
        self.assertEqual(
            historical_epoch([(LINUX_MAX_SECONDS - 60, epoch(9999))]),
            LINUX_MAX_SECONDS - 30,
        )

    def test_every_pem_chain_member_is_examined(self):
        chain = b"\n".join(
            b"-----BEGIN CERTIFICATE-----\n" + name + b"\n-----END CERTIFICATE-----"
            for name in [b"leaf", b"issuer", b"root"]
        )
        dates = [
            b"notBefore=Jan 01 00:00:00 2020 GMT\nnotAfter=Dec 31 23:59:59 9999 GMT\n",
            b"notBefore=Mar 01 00:00:00 2022 GMT\nnotAfter=Mar 01 00:01:00 2022 GMT\n",
            b"notBefore=Jan 01 00:00:00 2021 GMT\nnotAfter=Dec 31 23:59:59 9999 GMT\n",
        ]
        with patch("gpu_fixture_clock.subprocess.check_output", side_effect=dates) as openssl:
            intervals = certificate_intervals([{"certificate": base64.b64encode(chain).decode()}])
        self.assertEqual(openssl.call_count, 3)
        self.assertEqual(historical_epoch(intervals), epoch(2022, 3, 1) + 30)


if __name__ == "__main__":
    unittest.main()
