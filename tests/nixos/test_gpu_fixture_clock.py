import base64
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from gpu_fixture_clock import (
    BROKER_MAX_UTC, LINUX_MAX_SECONDS, MIN_VALIDITY_MARGIN, certificate_intervals, historical_epoch,
)


def epoch(year, month=1, day=1):
    return int(datetime(year, month, day, tzinfo=timezone.utc).timestamp())


class HistoricalClockTests(unittest.TestCase):
    def test_year_9999_expiry_uses_near_common_start(self):
        lower = epoch(2022, 3, 1)
        chosen = historical_epoch([(epoch(2020), epoch(9999)), (lower, epoch(9999))])
        self.assertEqual(chosen, lower + 3600)
        self.assertLess(chosen, LINUX_MAX_SECONDS)
        self.assertLessEqual(chosen + MIN_VALIDITY_MARGIN, BROKER_MAX_UTC)

    def test_short_interval_and_chain_intersection(self):
        lower = epoch(2022)
        intervals = [(lower, lower + 1200), (lower + 20, lower + 900)]
        chosen = historical_epoch(intervals)
        self.assertEqual(chosen, lower + 20 + (880 - MIN_VALIDITY_MARGIN - 1) // 2)
        self.assertTrue(all(start < chosen and chosen + MIN_VALIDITY_MARGIN < end for start, end in intervals))

    def test_invalid_intervals(self):
        for intervals in [[], [(10, 10)], [(11, 10)], [(10, 20), (21, 30)],
                          [(10, 20), (20, 30)], [(LINUX_MAX_SECONDS + 1, epoch(9999))]]:
            with self.subTest(intervals=intervals), self.assertRaises(ValueError):
                historical_epoch(intervals)

    def test_broker_lease_end_cap_is_inclusive(self):
        lower = BROKER_MAX_UTC - MIN_VALIDITY_MARGIN - 1
        self.assertEqual(
            historical_epoch([(lower, epoch(9999))]), lower + 1,
        )
        with self.assertRaises(ValueError):
            historical_epoch([(lower + 1, epoch(9999))])
        with self.assertRaises(ValueError):
            historical_epoch([(BROKER_MAX_UTC + 1, epoch(9999))])

    def test_certificate_end_requires_strict_processing_and_lease_room(self):
        lower = epoch(2022)
        for seconds in [1, 60, 190, MIN_VALIDITY_MARGIN, MIN_VALIDITY_MARGIN + 1]:
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                historical_epoch([(lower, lower + seconds)])
        self.assertEqual(historical_epoch([(lower, lower + MIN_VALIDITY_MARGIN + 2)]), lower + 1)

    def test_every_pem_chain_member_is_examined(self):
        chain = b"\n".join(
            b"-----BEGIN CERTIFICATE-----\n" + name + b"\n-----END CERTIFICATE-----"
            for name in [b"leaf", b"issuer", b"root"]
        )
        dates = [
            b"notBefore=Jan 01 00:00:00 2020 GMT\nnotAfter=Dec 31 23:59:59 9999 GMT\n",
            b"notBefore=Mar 01 00:00:00 2022 GMT\nnotAfter=Mar 01 00:15:00 2022 GMT\n",
            b"notBefore=Jan 01 00:00:00 2021 GMT\nnotAfter=Dec 31 23:59:59 9999 GMT\n",
        ]
        with patch("gpu_fixture_clock.subprocess.check_output", side_effect=dates) as openssl:
            intervals = certificate_intervals([{"certificate": base64.b64encode(chain).decode()}])
        self.assertEqual(openssl.call_count, 3)
        self.assertEqual(historical_epoch(intervals), epoch(2022, 3, 1) + (900 - MIN_VALIDITY_MARGIN - 1) // 2)


if __name__ == "__main__":
    unittest.main()
