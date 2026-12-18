from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import patch

from tracechain_agent.tls_library import discover_ssl_library


class TlsLibraryDiscoveryTests(unittest.TestCase):
    @patch("tracechain_agent.tls_library.shutil.which", return_value="/usr/bin/nm")
    @patch("tracechain_agent.tls_library._ssl_symbols")
    @patch("tracechain_agent.tls_library._mapped_candidates")
    def test_shared_compatible_library_for_concurrent_agents(
        self, mapped: object, symbols: object, _: object,
    ) -> None:
        common = Path("/lib/libssl.so.3")
        mapped.side_effect = [
            {common, Path("/lib/libboring-unrelated.so")},
            {common, Path("/lib/libssl-old.so")},
        ]
        symbols.return_value = {"SSL_read", "SSL_write"}
        self.assertEqual(discover_ssl_library([101, 202]), common)
        symbols.assert_called_once_with(common, "/usr/bin/nm")

    @patch("tracechain_agent.tls_library.shutil.which", return_value="/usr/bin/nm")
    @patch("tracechain_agent.tls_library._ssl_symbols", return_value={"SSL_read"})
    @patch("tracechain_agent.tls_library._mapped_candidates", return_value={Path("/lib/libssl.so")})
    def test_one_direction_does_not_claim_tls_coverage(self, *_: object) -> None:
        with self.assertRaisesRegex(ValueError, "没有可验证"):
            discover_ssl_library([101])

    @patch("tracechain_agent.tls_library.shutil.which", return_value="/usr/bin/nm")
    @patch("tracechain_agent.tls_library._ssl_symbols", return_value={"SSL_read", "SSL_write"})
    @patch("tracechain_agent.tls_library._mapped_candidates")
    def test_different_process_libraries_cannot_be_misbound(
        self, mapped: object, *_: object,
    ) -> None:
        mapped.side_effect = [{Path("/lib/a/libssl.so")}, {Path("/lib/b/libssl.so")}]
        with self.assertRaisesRegex(ValueError, "没有可验证"):
            discover_ssl_library([101, 202])

    @patch("tracechain_agent.tls_library.shutil.which", return_value="/usr/bin/nm")
    @patch("tracechain_agent.tls_library._ssl_symbols", return_value={"SSL_read", "SSL_write"})
    @patch("tracechain_agent.tls_library._mapped_candidates")
    def test_ambiguous_libraries_require_explicit_choice(
        self, mapped: object, *_: object,
    ) -> None:
        mapped.return_value = {Path("/lib/a/libssl.so"), Path("/lib/b/libssl.so")}
        with self.assertRaisesRegex(ValueError, "多个"):
            discover_ssl_library([101])


if __name__ == "__main__":
    unittest.main()
