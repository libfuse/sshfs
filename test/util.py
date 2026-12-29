#!/usr/bin/env python3
import subprocess
import pytest
import os
import shutil
import signal
import stat
import time
from os.path import join as pjoin
from contextlib import contextmanager

basename = pjoin(os.path.dirname(__file__), "..")


# A minimal SFTP server with a directory owned by a different user and two links.
FAKE_SSH = """#!/usr/bin/env python3
import os, struct, sys

def read(n):
    data = b""
    while len(data) < n:
        chunk = sys.stdin.buffer.read(n - len(data))
        if not chunk:
            sys.exit(0)
        data += chunk
    return data

def send(kind, payload):
    sys.stdout.buffer.write(struct.pack(">IB", len(payload) + 1, kind) + payload)
    sys.stdout.buffer.flush()

while True:
    (size,) = struct.unpack(">I", read(4))
    pkt = read(size)
    if pkt[0] == 1:    # INIT
        send(2, struct.pack(">I", 3))
    elif pkt[0] == 7:  # LSTAT
        mode = 0o120777 if pkt[9:] in (b"/short", b"/long") else 0o40755
        attrs = struct.pack(">IIII", 6, os.getuid() + 1, os.getgid() + 1, mode)
        send(105, pkt[1:5] + attrs)
    elif pkt[0] == 19:  # READLINK
        target = b"a/" * 4096 if pkt[9:] == b"/long" else b"a"
        send(104, pkt[1:5] + struct.pack(">II", 1, len(target)) + target + bytes(8))
    else:
        send(101, pkt[1:5] + struct.pack(">I", 8) + struct.pack(">II", 0, 0))
"""


def os_create(name):
    os.close(os.open(name, os.O_CREAT | os.O_RDWR))


@contextmanager
def os_open(name, flags):
    fd = os.open(name, flags)
    try:
        yield fd
    finally:
        os.close(fd)


def wait_for_mount(mount_process, mnt_dir, test_fn=os.path.ismount):
    elapsed = 0
    while elapsed < 30:
        if test_fn(mnt_dir):
            return True
        if mount_process.poll() is not None:
            pytest.fail("file system process terminated prematurely")
        time.sleep(0.1)
        elapsed += 0.1
    pytest.fail("mountpoint failed to come up")


FUSERMOUNT = "fusermount3"


def cleanup(mount_process, mnt_dir):
    subprocess.call(
        [FUSERMOUNT, "-z", "-u", mnt_dir],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    mount_process.terminate()
    try:
        mount_process.wait(1)
    except subprocess.TimeoutExpired:
        mount_process.kill()


def umount(mount_process, mnt_dir):
    subprocess.check_call([FUSERMOUNT, "-z", "-u", mnt_dir])
    assert not os.path.ismount(mnt_dir)

    # Give mount process a little while to terminate. Popen.wait(timeout)
    # was only added in 3.3...
    elapsed = 0
    while elapsed < 30:
        code = mount_process.poll()
        if code is not None:
            if code == 0:
                return
            pytest.fail(f"file system process terminated with code {code}")
        time.sleep(0.1)
        elapsed += 0.1
    pytest.fail("mount process did not terminate")


def safe_sleep(secs):
    """Like time.sleep(), but sleep for at least *secs*

    `time.sleep` may sleep less than the given period if a signal is
    received. This function ensures that we sleep for at least the
    desired time.
    """

    now = time.time()
    end = now + secs
    while now < end:
        time.sleep(end - now)
        now = time.time()


def fuse_test_marker():
    """Return a pytest.marker that indicates FUSE availability

    If system/user/environment does not support FUSE, return
    a `pytest.mark.skip` object with more details. If FUSE is
    supported, return `pytest.mark.uses_fuse()`.
    """

    def skip(reason: str):
        return pytest.mark.skip(reason=reason)

    fusermount_path = shutil.which(FUSERMOUNT)
    if not fusermount_path:
        return skip(f"Can't find {FUSERMOUNT} executable")

    if not os.path.exists("/dev/fuse"):
        return skip("FUSE kernel module does not seem to be loaded")

    if os.getuid() == 0:
        return pytest.mark.uses_fuse()

    mode = os.stat(fusermount_path).st_mode
    if mode & stat.S_ISUID == 0:
        return skip(f"{FUSERMOUNT} executable not setuid, and we are not root.")

    try:
        fd = os.open("/dev/fuse", os.O_RDWR)
    except OSError as exc:
        return skip(f"Unable to open /dev/fuse: {exc.strerror}")
    else:
        os.close(fd)

    return pytest.mark.uses_fuse()


def libfuse3_path():
    """Path of the libfuse3 dylib the sshfs binary links against (macOS), or None"""
    linked = subprocess.run(
        ["otool", "-L", pjoin(basename, "sshfs")],
        stdout=subprocess.PIPE,
        universal_newlines=True,
        check=True,
    ).stdout
    for line in linked.splitlines()[1:]:
        path = line.strip().split(" (compatibility", 1)[0]
        if "libfuse3" in os.path.basename(path):
            return path
    return None


def require_macfuse_lazy_mount():
    """Skip unless TEST_WITH_MACFUSE=1, which only CI sets; then fail unless
    sshfs links against macFUSE 5.3.3 or later, which delays the mount until
    the session is first used (it exports fuse_darwin_mount_started). Older
    macFUSE and FUSE-T mount in fuse_mount(), before sshfs connects."""
    if os.environ.get("TEST_WITH_MACFUSE") != "1":
        pytest.skip("set TEST_WITH_MACFUSE=1 to run the macFUSE tests")
    lib = libfuse3_path()
    if lib is None:
        pytest.fail("sshfs is not linked against libfuse3")
    symbols = subprocess.run(
        ["nm", "-gjU", lib],
        stdout=subprocess.PIPE,
        universal_newlines=True,
        check=True,
    ).stdout.split()
    if "_fuse_darwin_mount_started" not in symbols:
        pytest.fail("%s has no fuse_darwin_mount_started (macFUSE 5.3.3+ is required)" % lib)


def run_isolated(cmdline, out_file, timeout, env=None):
    """Run cmdline in its own process group with its output in out_file.

    Returns (exit status, output); the status is None on timeout. The output
    goes to a file, not a pipe, because helper processes left behind by a failed
    mount start can keep a pipe open after the process itself is gone. The
    whole group is killed afterwards.
    """
    with open(out_file, "w") as out:
        proc = subprocess.Popen(
            cmdline,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            rc = None
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # nothing left to kill; macOS reports EPERM if only zombies remain
                pass
            proc.wait()
    with open(out_file) as f:
        return rc, f.read()


# Use valgrind if requested
if os.environ.get("TEST_WITH_VALGRIND", "no").lower().strip() not in (
    "no",
    "false",
    "0",
):
    base_cmdline = ["valgrind", "-q", "--"]
else:
    base_cmdline = []
