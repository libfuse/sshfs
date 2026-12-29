#!/usr/bin/env python3
"""Verify that a pytest JUnit report has no skips and ran test_sshfs."""

import sys
import xml.etree.ElementTree as ET


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_junit.py <junit-xml>", file=sys.stderr)
        return 2

    root = ET.parse(sys.argv[1]).getroot()
    skipped = root.findall(".//skipped")
    if skipped:
        print(f"::error::{len(skipped)} test(s) were skipped")
        return 1

    mounted = [
        tc
        for tc in root.findall(".//testcase")
        if tc.get("name", "").startswith("test_sshfs[")
    ]
    if not mounted:
        print("::error::no test_sshfs[...] mount test was run")
        return 1

    print(f"{len(mounted)} test_sshfs[...] mount test(s) ran, 0 skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
