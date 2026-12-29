#!/usr/bin/env python3
"""Tests for hostname validation — no FUSE mount required."""

if __name__ == "__main__":
    import pytest
    import sys

    sys.exit(pytest.main([__file__] + sys.argv[1:]))

import subprocess
from util import base_cmdline, basename
from os.path import join as pjoin


def _reject(mnt, *source, reason="invalid hostname"):
    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"), "-f", "-o", "ssh_command=/dev/null", *source, mnt,
    ]
    res = subprocess.run(cmdline, stdin=subprocess.DEVNULL, capture_output=True,
                         timeout=10, text=True)
    assert res.returncode != 0
    assert reason in res.stderr


def test_reject_bad_bracketed_host(tmp_path):
    _reject(tmp_path, "[-oProxyCommand=echo pwned]:/path")
    _reject(tmp_path, "[::1]extra:/path", reason="missing ':' after hostname")


def test_reject_dash_host_after_doubledash(tmp_path):
    _reject(tmp_path, "--", "-oProxyCommand=echo pwned:/path")
