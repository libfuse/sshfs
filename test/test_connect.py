#!/usr/bin/env python3
"""sshfs must connect before it mounts: until then nothing answers requests for
the mountpoint. The stand-in for ssh waits until it is told to go on."""

if __name__ == "__main__":
    import pytest
    import sys

    sys.exit(pytest.main([__file__] + sys.argv[1:]))

import os
import signal
import subprocess
import time
from contextlib import contextmanager
from os.path import join as pjoin

import pytest

from util import base_cmdline, basename, cleanup, fuse_test_marker, umount, wait_for_mount

pytestmark = fuse_test_marker()

# Writes the file descriptors it inherited to "started", waits for "go", and is
# then just enough of an SFTP server to mount an empty directory.
FAKE_SSH = r'''#!/usr/bin/env python3
import os, struct, sys, time

os.chdir(os.path.dirname(os.path.abspath(__file__)))

def read(n):
    data = sys.stdin.buffer.read(n)
    if len(data) < n:
        sys.exit(0)
    return data

def send(kind, payload):
    sys.stdout.buffer.write(struct.pack(">IB", len(payload) + 1, kind) + payload)
    sys.stdout.buffer.flush()

fds = [str(fd) for fd in range(3, 256) if os.path.exists(f"/dev/fd/{fd}")]
with open("started.tmp", "w") as fh:
    fh.write(" ".join(fds))
os.rename("started.tmp", "started")
for _ in range(3000):
    if os.path.exists("go"):
        break
    time.sleep(0.02)

while True:
    pkt = read(struct.unpack(">I", read(4))[0])
    if pkt[0] == 1:  # INIT
        send(2, struct.pack(">I", 3))
    elif pkt[0] in (7, 17):  # LSTAT, STAT
        send(105, pkt[1:5] + struct.pack(">II", 4, 0o40755))
    else:  # unsupported
        send(101, pkt[1:5] + struct.pack(">III", 8, 0, 0))
'''


@contextmanager
def connecting_sshfs(tmp_path, mountpoint, **kwargs):
    """Start sshfs and wait until it has started the stand-in for ssh"""

    helper = tmp_path / "waiting_ssh"
    helper.write_text(FAKE_SSH)
    helper.chmod(0o755)
    # a bare command name: sshfs splits ssh_command at spaces
    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"), "-f", "-o", "ssh_command=waiting_ssh",
        "dummy:/", str(mountpoint),
    ]
    env = dict(os.environ, PATH=str(tmp_path) + os.pathsep + os.environ["PATH"])
    proc = subprocess.Popen(cmdline, env=env, **kwargs)
    try:
        deadline = time.monotonic() + 20
        while not (tmp_path / "started").exists():
            assert time.monotonic() < deadline, "ssh was not started"
            time.sleep(0.02)
        yield proc
    finally:
        cleanup(proc, str(mountpoint))
        (tmp_path / "go").touch()  # the stand-in notices that sshfs is gone


@pytest.fixture
def mnt_dir(tmp_path):
    path = tmp_path / "parent" / "mnt"
    path.mkdir(parents=True)
    return path


def inherited_sockets(pid):
    """Sockets that other programs started by this process would get (Linux)"""

    for fd in os.listdir(f"/proc/{pid}/fd"):
        if os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
            with open(f"/proc/{pid}/fdinfo/{fd}") as fh:
                flags = dict(line.split(":", 1) for line in fh)["flags"]
            if not int(flags, 8) & os.O_CLOEXEC:
                yield fd


@pytest.mark.parametrize("closed_fds", [(), (0, 1, 2)], ids=["stdio", "no_stdio"])
def test_mountpoint_usable_while_connecting(tmp_path, mnt_dir, closed_fds):
    def close_fds():
        for fd in closed_fds:
            os.close(fd)

    with connecting_sshfs(tmp_path, mnt_dir, preexec_fn=close_fds) as proc:
        # looks at the mountpoint too; a child process, because it may block
        subprocess.run(["ls", "-la", str(mnt_dir.parent)], check=True, timeout=10)
        assert not os.path.ismount(mnt_dir)

        (tmp_path / "go").touch()
        wait_for_mount(proc, str(mnt_dir))
        if not base_cmdline and os.path.exists("/proc/self/fdinfo"):
            assert not list(inherited_sockets(proc.pid))
        umount(proc, str(mnt_dir))


def test_mount_failure_after_connecting(tmp_path, mnt_dir):
    with connecting_sshfs(tmp_path, mnt_dir, stderr=subprocess.PIPE) as proc:
        mnt_dir.rmdir()
        (tmp_path / "go").touch()
        output = proc.communicate(timeout=20)[1].decode()
        assert proc.returncode == 1, output
        assert str(mnt_dir) in output


def test_terminate_while_connecting(tmp_path, mnt_dir):
    """Nothing is mounted yet, so a signal can end sshfs at once"""

    with connecting_sshfs(tmp_path, mnt_dir) as proc:
        proc.terminate()
        assert proc.wait(timeout=20) == -signal.SIGTERM


def test_fuse_device_not_inherited(tmp_path):
    """A device that was mounted by the caller must not leak into ssh"""

    with open("/dev/fuse", "r+b", buffering=0) as dev:
        fd = dev.fileno()
        with connecting_sshfs(tmp_path, f"/dev/fd/{fd}", pass_fds=[fd]):
            assert str(fd) not in (tmp_path / "started").read_text().split()
