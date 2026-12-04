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


def historical_epoch(intervals):
    """Choose near the common notBefore, not a midpoint towards year 9999."""
    if not intervals or any(lower >= upper for lower, upper in intervals):
        raise ValueError("invalid certificate intervals")
    lower = max(1, max(start for start, _ in intervals))
    upper = min(LINUX_MAX_SECONDS, min(end for _, end in intervals))
    if lower >= upper:
        raise ValueError("no Linux-supported certificate interval")
    return lower + min(3600, (upper - lower) // 2)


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
