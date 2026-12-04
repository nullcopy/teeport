"""Controlled historical GPU fixture clock; never authentic freshness or NTP."""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import sys


# Conservative whole-second bound for Linux's signed nanosecond timekeeping.
LINUX_MAX_SECONDS = (2**63 - 1) // 1_000_000_000 - 1
BROKER_MAX_UTC = 4_102_444_800
# Fixture-only room for service startup, 10s processing and the full 180s lease.
MIN_VALIDITY_MARGIN = 600


def historical_epoch(intervals):
    """Choose near the common notBefore, not a midpoint towards year 9999."""
    if not intervals or any(lower >= upper for lower, upper in intervals):
        raise ValueError("invalid certificate intervals")
    lower = max(0, max(start for start, _ in intervals))
    latest = min(
        LINUX_MAX_SECONDS - MIN_VALIDITY_MARGIN,
        BROKER_MAX_UTC - MIN_VALIDITY_MARGIN,
        min(end for _, end in intervals) - MIN_VALIDITY_MARGIN - 1,
    )
    if lower >= latest:
        raise ValueError("no supported certificate interval with processing and lease room")
    return lower + min(3600, max(1, (latest - lower) // 2))


def certificate_intervals(reports):
    intervals = []
    for report in reports:
        encoded = base64.b64decode(report["certificate"], validate=True)
        # Each archived report can contain a complete PEM chain.
        certificates = re.findall(
            rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            encoded, re.S,
        ) or [encoded]
        for certificate in certificates:
            dates = subprocess.check_output(
                ["openssl", "x509", "-noout", "-dates"],
                input=certificate, stderr=subprocess.DEVNULL,
            ).decode("ascii").splitlines()
            if len(dates) != 2 or not dates[0].startswith("notBefore=") or not dates[1].startswith("notAfter="):
                raise ValueError("invalid certificate dates")
            intervals.append(tuple(
                int(datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
                    .replace(tzinfo=timezone.utc).timestamp())
                for line in dates
            ))
    return intervals


if __name__ == "__main__":
    reports = json.loads(Path(sys.argv[1]).read_text())
    Path(sys.argv[2]).write_text(str(historical_epoch(certificate_intervals(reports))))
