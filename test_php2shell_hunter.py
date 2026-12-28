import tempfile
import unittest
from pathlib import Path

import php2shell_hunter as h

LINE = '{ip} - - [28/Dec/2026:10:{m:02d}:00 +0300] "{method} /index.php HTTP/1.1" {status} 10 "-" "-"'


class Tests(unittest.TestCase):
    def test_versions(self):
        for version, expected in [("8.3.35", "vulnerable"), ("8.3.36", "fixed"), ("8.4.27", "fixed"),
                                  ("8.1.30", "vulnerable"), ("7.4.33", "vulnerable"), ("8.6.0", "unknown")]:
            self.assertEqual(h.check_version(version)[0], expected, version)

    def test_burst_then_success_is_high(self):
        lines = [LINE.format(ip="203.0.113.5", m=i, method="POST", status=502) for i in range(5)]
        self.assertEqual(h.scan_access(lines)[0]["severity"], "medium")
        lines.append(LINE.format(ip="203.0.113.5", m=6, method="POST", status=200))
        self.assertEqual(h.scan_access(lines)[0]["severity"], "high")

    def test_slow_or_get_errors_are_ignored(self):
        slow = [LINE.format(ip="203.0.113.5", m=i * 12, method="POST", status=502) for i in range(5)]
        gets = [LINE.format(ip="203.0.113.5", m=i, method="GET", status=502) for i in range(9)]
        self.assertEqual(h.scan_access(slow + gets), [])

    def test_processes(self):
        bad = '{"parent": "/usr/sbin/php-fpm8.3", "process": "/bin/sh", "command_line": "sh -c id"}'
        good = '{"parent": "sshd", "process": "/bin/bash", "command_line": "bash"}'
        self.assertEqual(len(h.scan_processes([bad, good])), 1)

    def test_webroot(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, ".user.ini").write_text("auto_prepend_file=.cache.php")
            Path(d, ".cache.php").write_text("")
            Path(d, "index.php").write_text("")
            self.assertEqual({f["signal"] for f in h.scan_webroot(d)}, {"auto_prepend_file", "hidden_php_file"})


if __name__ == "__main__":
    unittest.main()
