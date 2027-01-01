#!/usr/bin/env python3
"""fsync() and close() must wait for the writes and report failed ones, also
when another copy of the descriptor is closed at the same time.

These use a minimal SFTP server that injects the faults, so they need FUSE but
no SSH server.
"""

if __name__ == "__main__":
    import pytest
    import sys

    sys.exit(pytest.main([__file__] + sys.argv[1:]))

import errno
import os
import subprocess
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from os.path import join as pjoin

import pytest

from util import (
    base_cmdline,
    basename,
    cleanup,
    fuse_test_marker,
    umount,
    wait_for_mount,
)

pytestmark = fuse_test_marker()

# Serves a single file, "file", and discards the data. The file named by
# SFTP_MODE says how to answer a WRITE, and may change at any time:
#   ok    success
#   fail  failure
#   hold  not until the mode changes
#   lag   success, but only once the next WRITE has arrived
#   fail N  failure for the Nth WRITE, the others not until the mode changes
SFTP_SERVER = r'''#!/usr/bin/env python3
import os, select, struct

INIT, OPEN, CLOSE, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT, STAT = (
    1, 3, 4, 6, 7, 8, 9, 10, 17
)
VERSION, STATUS, HANDLE, ATTRS = 2, 101, 102, 105
OK, NO_SUCH_FILE, FAILURE, UNSUPPORTED = 0, 2, 4, 8

size = 0
writes = []  # ids of all WRITEs
held = []  # ids of the unanswered ones


def recv(n):
    data = b""
    while len(data) < n:
        try:
            chunk = os.read(0, n - len(data))
        except OSError:
            # sshfs has exited without reading the last reply
            chunk = b""
        if not chunk:
            os._exit(0)
        data += chunk
    return data


def send(kind, payload):
    data = struct.pack(">IB", len(payload) + 1, kind) + payload
    try:
        while data:
            data = data[os.write(1, data) :]
    except OSError:
        os._exit(0)


def string(data):
    return struct.pack(">I", len(data)) + data


def get_string(buf):
    n = struct.unpack_from(">I", buf)[0]
    return buf[4 : 4 + n], buf[4 + n :]


def status(code):
    return STATUS, struct.pack(">I", code) + string(b"") + string(b"")


def attrs(path):
    name = path.strip(b"/")
    if name in (b"", b"."):
        mode = 0o040755
    elif name == b"file":
        mode = 0o100644
    else:
        return status(NO_SUCH_FILE)
    # flags: size | uidgid | permissions | acmodtime
    ids = (os.getuid(), os.getgid())
    return ATTRS, struct.pack(">IQIIIII", 0xF, size, *ids, mode, 0, 0)


def answer_writes():
    with open(os.environ["SFTP_MODE"]) as fh:
        mode = fh.read()
    if mode.startswith("fail "):
        for req_id in writes[int(mode[5:]) - 1 :][:1]:
            if req_id in held:
                held.remove(req_id)
                send(STATUS, req_id + status(FAILURE)[1])
        return
    keep = {"hold": len(held), "lag": 1}.get(mode, 0)
    while len(held) > keep:
        kind, payload = status(FAILURE if mode == "fail" else OK)
        send(kind, held.pop(0) + payload)


while True:
    while not select.select([0], [], [], 0.01)[0]:
        answer_writes()
    answer_writes()
    packet = recv(struct.unpack(">I", recv(4))[0])
    kind, body = packet[0], packet[1:]
    if kind == INIT:
        send(VERSION, struct.pack(">I", 3))
        continue
    req_id, body = body[:4], body[4:]
    if kind == WRITE:
        offset, length = struct.unpack_from(">QI", get_string(body)[1])
        size = max(size, offset + length)
        writes.append(req_id)
        held.append(req_id)
        answer_writes()
        continue
    if kind in (LSTAT, STAT):
        reply = attrs(get_string(body)[0])
    elif kind == FSTAT:
        reply = attrs(b"file")
    elif kind == OPEN:
        reply = HANDLE, string(b"h")
    elif kind in (CLOSE, SETSTAT, FSETSTAT):
        reply = status(OK)
    else:
        reply = status(UNSUPPORTED)
    send(reply[0], req_id + reply[1])
'''


@contextmanager
def faulty_mount(tmpdir, opts=()):
    """Mount the server above; yields (path of the file, function to set the mode)"""

    mode = tmpdir.join("mode")

    def set_mode(value):
        # the server must not see a half-written file
        tmpdir.join("mode.new").write(value)
        os.rename(str(tmpdir.join("mode.new")), str(mode))

    set_mode("ok")
    helper = tmpdir.join("faulty_sftp.py")
    helper.write(SFTP_SERVER)
    helper.chmod(0o755)
    mnt_dir = str(tmpdir.mkdir("mnt"))

    env = dict(
        os.environ,
        PATH=str(tmpdir) + os.pathsep + os.environ["PATH"],
        G_DEBUG="fatal-warnings",
        SFTP_MODE=str(mode),
    )
    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"),
        "-f",
        "dummy:/",
        mnt_dir,
        # a bare command name: sshfs splits ssh_command at spaces
        "-o",
        "ssh_command=faulty_sftp.py",
    ]
    for opt in opts:
        cmdline += ["-o", opt]

    mount_process = subprocess.Popen(cmdline, env=env)
    try:
        wait_for_mount(mount_process, mnt_dir)
        yield pjoin(mnt_dir, "file"), set_mode
        # else the unmount may drop the last RELEASE, which LeakSanitizer reports
        with suppress(OSError):
            os.statvfs(mnt_dir)
    except BaseException:
        # a process may still wait for a reply, and could not be killed
        mount_process.kill()
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


def result(func, *args):
    """errno of a call, 0 if it succeeded"""

    try:
        func(*args)
    except OSError as exc:
        return exc.errno
    return 0


def close_copy(fd):
    os.close(os.dup(fd))


# With other copies still open, FreeBSD does not tell sshfs about a close
reports_each_close = pytest.mark.skipif(
    sys.platform.startswith("freebsd"), reason="FLUSH is only sent at the last close"
)


@reports_each_close
@pytest.mark.parametrize("last", [os.fsync, close_copy])
def test_all_wait_for_writes(tmpdir, last):
    """Nobody may return success while the outcome of a write is unknown."""

    # the threads can only end, if stuck, once faulty_mount() has killed sshfs
    with ThreadPoolExecutor(3) as pool, faulty_mount(tmpdir) as (path, set_mode):
        set_mode("hold")
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, b"x" * 4096)
        os.write(fd, b"x" * 4096)
        calls = [pool.submit(result, close_copy, fd) for _ in range(2)]
        early = wait(calls, 0.5, FIRST_COMPLETED).done
        calls.append(pool.submit(result, last, fd))
        early |= wait(calls, 0.5, FIRST_COMPLETED).done
        # answers the first write only
        set_mode("lag")
        early |= wait(calls, 0.5, FIRST_COMPLETED).done
        assert not early
        set_mode("fail")
        assert [call.result(20) for call in calls] == [errno.EIO] * 3
        result(os.close, fd)


def test_close_does_not_wait_for_later_writes(tmpdir):
    """close() must return although another thread keeps on writing."""

    with ThreadPoolExecutor(1) as pool, faulty_mount(tmpdir) as (path, set_mode):
        # there is always an unanswered write
        set_mode("lag")
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, b"x")
        closer = pool.submit(close_copy, fd)
        deadline = time.monotonic() + 20
        while not closer.done() and time.monotonic() < deadline:
            os.write(fd, b"x")
        assert closer.done()
        set_mode("ok")
        os.close(fd)


def wait_for_replies(tmpdir):
    """Returns once sshfs has got the replies that set_mode() has allowed"""

    assert result(os.stat, tmpdir.join("mnt", "missing")) == errno.ENOENT


@contextmanager
def two_writers(tmpdir):
    """Yields (two functions that run a call in a thread of their own, fd, set_mode)

    FUSE tells sshfs the ID of the thread, so they are like two processes.
    """

    with ThreadPoolExecutor(1) as a, ThreadPoolExecutor(1) as b:
        with faulty_mount(tmpdir) as (path, set_mode):
            set_mode("hold")
            fd = os.open(path, os.O_WRONLY)
            yield (
                lambda *args: a.submit(result, *args),
                lambda *args: b.submit(result, *args),
                fd,
                set_mode,
            )
            os.close(fd)


@reports_each_close
def test_close_ignores_failure_of_later_write(tmpdir):
    """A close gets only the failures of writes that were sent before it."""

    with two_writers(tmpdir) as (a, b, fd, set_mode):
        assert a(os.write, fd, b"x").result(20) == 0
        closer = a(close_copy, fd)
        assert not wait([closer], 0.5).done
        set_mode("fail 2")
        assert b(os.write, fd, b"x").result(20) == 0
        wait_for_replies(tmpdir)
        assert not closer.done()
        set_mode("ok")
        assert closer.result(20) == 0
        assert b(close_copy, fd).result(20) == errno.EIO
        assert b(os.fsync, fd).result(20) == 0


@reports_each_close
@pytest.mark.parametrize("report", [os.fsync, close_copy])
def test_close_leaves_error_of_other_writer(tmpdir, report):
    """Both writers get an error, also if the close of one waits for both."""

    with two_writers(tmpdir) as (a, b, fd, set_mode):
        assert a(os.write, fd, b"x").result(20) == 0
        assert b(os.write, fd, b"x").result(20) == 0
        set_mode("fail 1")
        wait_for_replies(tmpdir)
        closer = a(close_copy, fd)
        assert not wait([closer], 0.5).done
        set_mode("fail 2")
        assert closer.result(20) == errno.EIO
        set_mode("ok")
        assert b(report, fd).result(20) == errno.EIO
        assert b(os.fsync, fd).result(20) == 0


@reports_each_close
def test_fsync_reports_error_of_second_writer(tmpdir):
    """If two writes have failed before the first close, fsync() knows both."""

    with two_writers(tmpdir) as (a, b, fd, set_mode):
        assert a(os.write, fd, b"x").result(20) == 0
        assert b(os.write, fd, b"x").result(20) == 0
        set_mode("fail")
        wait_for_replies(tmpdir)
        assert a(close_copy, fd).result(20) == errno.EIO
        assert b(os.fsync, fd).result(20) == errno.EIO
        assert b(os.fsync, fd).result(20) == 0


def nobody(fd):
    pass


def run_child(fd):
    # the child's copy is closed when it exits
    subprocess.check_call(["true"], pass_fds=[fd])


def run_child_cloexec(fd):
    # the child's copy is closed by exec()
    subprocess.check_call(["true"])


@pytest.mark.parametrize("opts", [[], ["max_conns=4"]], ids=["default", "max_conns"])
@pytest.mark.parametrize(
    "report", [os.fsync, pytest.param(close_copy, marks=reports_each_close)]
)
@pytest.mark.parametrize("other", [nobody, run_child, run_child_cloexec])
def test_child_does_not_take_write_error(tmpdir, opts, report, other):
    """The writer gets the error, once, although a child has closed its copy."""

    with faulty_mount(tmpdir, opts) as (path, set_mode):
        set_mode("fail")
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, b"x" * 4096)
        other(fd)
        other(fd)
        assert result(report, fd) == errno.EIO

        set_mode("ok")
        assert result(report, fd) == 0
        os.write(fd, b"x" * 4096)
        assert result(os.fsync, fd) == 0
        assert result(os.close, fd) == 0


def test_fsync_reports_write_error_of_other_thread(tmpdir):
    """close() only knows the thread that wrote, fsync() does not need to."""

    with ThreadPoolExecutor(1) as pool, faulty_mount(tmpdir) as (path, set_mode):
        set_mode("fail")
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, b"x" * 4096)
        run_child(fd)
        assert pool.submit(result, os.fsync, fd).result(20) == errno.EIO
        assert result(os.close, fd) == 0


def command_ok(fd, write):
    """Like date (or true) > file: fails if closing its output does"""

    code = "import os; %s; os.close(1)" % ("os.write(1, b'x')" if write else "pass")
    cmdline = [sys.executable, "-c", code]
    return subprocess.call(cmdline, stdout=fd, stderr=subprocess.DEVNULL) == 0


@reports_each_close
def test_shared_output_after_write_error(tmpdir):
    """An old error must not fail all later commands of "(a; b; c) > file"."""

    with faulty_mount(tmpdir) as (path, set_mode):
        fd = os.open(path, os.O_WRONLY)
        assert command_ok(fd, write=True)
        set_mode("fail")
        assert not command_ok(fd, write=True)
        set_mode("ok")
        assert command_ok(fd, write=True)
        assert command_ok(fd, write=False)
        os.close(fd)


def test_shared_output_after_write_error_of_parent(tmpdir):
    """The same if the shell wrote the data, which does not close the file."""

    with faulty_mount(tmpdir) as (path, set_mode):
        set_mode("fail")
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, b"x")
        # whoever closes first gets the error, here perhaps unnoticed in exec()
        run_child_cloexec(fd)
        # a command whose own write fails does not take the place of the shell
        assert not command_ok(fd, write=True)
        set_mode("ok")
        assert command_ok(fd, write=True)
        assert command_ok(fd, write=False)
        assert result(os.close, fd) == errno.EIO
