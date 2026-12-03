"""Offline boundary tests; these tests never perform collateral acquisition."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("capture_acquisition", ROOT / "acquire-capture-collateral.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CollateralBoundaries(unittest.TestCase):
    def test_only_explicit_public_nvidia_crl_resource_roles(self):
        self.assertTrue(collector.CRL_URL.fullmatch("https://crl.ndis.nvidia.com/crl/l1-root.crl"))
        for value in (
            "http://127.0.0.1/crl/l1-root.crl",
            "https://crl.ndis.nvidia.com.evil.example/crl/l1-root.crl",
            "https://user@crl.ndis.nvidia.com/crl/l1-root.crl",
            "https://crl.ndis.nvidia.com:444/crl/l1-root.crl",
            "https://crl.ndis.nvidia.com/crl/../l1-root.crl",
            "https://crl.ndis.nvidia.com/crl/l1-root.crl?token=secret",
            "file:///etc/passwd",
        ):
            self.assertIsNone(collector.CRL_URL.fullmatch(value))

    def test_public_is_not_enough_multicast_and_special_addresses_deny(self):
        for value in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "224.0.0.1",
                      "240.0.0.1", "::1", "fe80::1", "ff02::1", "::"):
            self.assertFalse(collector.ocsp.public_unicast(value), value)
        self.assertTrue(collector.ocsp.public_unicast("8.8.8.8"))

    def test_explicit_finite_request_and_object_limits(self):
        self.assertEqual(collector.OCSP_LIMIT, 16)
        self.assertEqual(collector.CRL_LIMIT, 12)
        self.assertEqual(collector.ocsp.LIMIT, 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
