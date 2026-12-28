# PHP2Shell Hunter

Looks for signs of PHP2Shell exploitation (CVE-2026-109618 and CVE-2026-109619) on PHP servers.

Python 3 only, no extra packages.

## What it finds

- Bursts of 5xx errors on POST requests, and a 200 straight after
- PHP memory exhaustion together with worker crashes
- PHP workers starting shells or download tools
- Persistence files: `.user.ini` with `auto_prepend_file`, and hidden PHP files
- PHP versions older than the fixed releases

## Usage

```bash
python3 php2shell_hunter.py --access samples/access.log --errors samples/php-error.log --processes samples/processes.jsonl --php-version 8.3.30
```

Output with the included sample data:

```
[VERSION] VULNERABLE: PHP 8.3.30: upgrade to 8.3.36 or later
[HIGH] post_5xx_burst: 203.0.113.45: 6 POST requests ended in 5xx, then a 200
[HIGH] oom_and_crash: 1 memory exhaustion errors and 1 worker crashes
[CRITICAL] php_spawned_process: php-fpm started: sh -c whoami
Verdict: LIKELY COMPROMISE: isolate the host and start incident response
```

Run the tests with `python3 -m unittest`.

## Good to know

- Linux distributions backport fixes, so confirm the version result in the package changelog.
- One signal alone is weak. The verdict combines several.
- A clean result does not prove that a server is safe.

MITRE ATT&CK: T1190, T1059.004, T1505.003

## References

- https://www.exaforce.com/blogs/php2shell-php-rce-analysis
- https://logtotal.com/blogs/php2shell-detection/
