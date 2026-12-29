#!/usr/bin/env python3

if __name__ == "__main__":
    import pytest
    import sys

    sys.exit(pytest.main([__file__] + sys.argv[1:]))

import subprocess
import ctypes
import os
import sys
import time
import pytest
import stat
import struct
import shutil
import filecmp
import errno
import grp
import pwd
import signal
import socket
from concurrent.futures import ThreadPoolExecutor
from tempfile import NamedTemporaryFile
from contextlib import contextmanager, suppress
from pathlib import Path
from util import (
    wait_for_mount,
    umount,
    cleanup,
    base_cmdline,
    basename,
    fuse_test_marker,
    FAKE_SSH,
    safe_sleep,
    os_create,
    os_open,
)
from os.path import join as pjoin

TEST_FILE = __file__

pytestmark = fuse_test_marker()

with open(TEST_FILE, "rb") as fh:
    TEST_DATA = fh.read()


def name_generator(__ctr=[0]) -> str:
    """Generate a fresh filename on each call"""

    __ctr[0] += 1
    return f"testfile_{__ctr[0]}"


@pytest.mark.parametrize(
    "debug",
    [pytest.param(False, id="debug=false"), pytest.param(True, id="debug=true")],
)
@pytest.mark.parametrize(
    "cache_timeout",
    [pytest.param(0, id="cache_timeout=0"), pytest.param(1, id="cache_timeout=1")],
)
@pytest.mark.parametrize(
    "sync_rd",
    [pytest.param(True, id="sync_rd=true"), pytest.param(False, id="sync_rd=false")],
)
@pytest.mark.parametrize(
    "multiconn",
    [
        pytest.param(True, id="multiconn=true"),
        pytest.param(False, id="multiconn=false"),
    ],
)
def test_sshfs(
    tmpdir, debug: bool, cache_timeout: int, sync_rd: bool, multiconn: bool, capfd
) -> None:

    # Avoid false positives from debug messages
    # if debug:
    #    capfd.register_output(r'^   unique: [0-9]+, error: -[0-9]+ .+$',
    #                          count=0)

    # Avoid false positives from storing key for localhost
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)

    # Test if we can ssh into localhost without password
    try:
        res = subprocess.call(
            [
                "ssh",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "ChallengeResponseAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "localhost",
                "--",
                "true",
            ],
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        res = 1
    if res != 0:
        pytest.fail("Unable to ssh into localhost without password prompt.")

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"),
        "-f",
        f"localhost:{src_dir}",
        mnt_dir,
    ]
    if debug:
        cmdline += ["-o", "sshfs_debug"]

    if sync_rd:
        cmdline += ["-o", "sync_readdir"]

    # SSHFS Cache
    if cache_timeout == 0:
        cmdline += ["-o", "dir_cache=no"]
    else:
        cmdline += ["-o", f"dcache_timeout={cache_timeout}", "-o", "dir_cache=yes"]

    # FUSE Cache
    cmdline += ["-o", "entry_timeout=0", "-o", "attr_timeout=0"]

    if multiconn:
        cmdline += ["-o", "max_conns=3"]

    new_env = dict(os.environ)  # copy, don't modify

    # Abort on warnings from glib
    new_env["G_DEBUG"] = "fatal-warnings"

    mount_process = subprocess.Popen(cmdline, env=new_env)
    try:
        wait_for_mount(mount_process, mnt_dir)

        tst_statvfs(src_dir, mnt_dir)
        tst_readdir(src_dir, mnt_dir)
        tst_open_read(src_dir, mnt_dir)
        tst_open_write(src_dir, mnt_dir)
        tst_append(src_dir, mnt_dir)
        tst_seek(src_dir, mnt_dir)
        tst_create(mnt_dir)
        tst_passthrough(src_dir, mnt_dir, cache_timeout)
        tst_mkdir(mnt_dir)
        tst_rmdir(src_dir, mnt_dir, cache_timeout)
        tst_rename(mnt_dir)
        tst_rename_over(mnt_dir)
        tst_rename_noreplace(mnt_dir)
        tst_chmod(mnt_dir)
        tst_fsync(src_dir, mnt_dir)
        tst_unlink(src_dir, mnt_dir, cache_timeout)
        tst_symlink(mnt_dir)
        if os.getuid() == 0:
            tst_chown(mnt_dir)

        # SSHFS only supports one second resolution when setting
        # file timestamps.
        tst_utimens(mnt_dir, tol=1)
        tst_utimens_now(mnt_dir)
        tst_utimens_omit(mnt_dir)

        tst_link(mnt_dir, cache_timeout)
        tst_truncate_path(mnt_dir)
        tst_truncate_fd(mnt_dir)
        tst_open_unlink(mnt_dir)
        tst_open_writeonly_read(mnt_dir)
        tst_access(mnt_dir)
        tst_mkdir_exist(mnt_dir)
        tst_readdir_repeated(mnt_dir)
        tst_rename_sibling(mnt_dir)
        tst_rename_open_release(mnt_dir)
        tst_rewinddir_after_rename(src_dir, mnt_dir)
    except Exception as exc:
        cleanup(mount_process, mnt_dir)
        raise exc
    else:
        umount(mount_process, mnt_dir)


def tst_unlink(src_dir, mnt_dir, cache_timeout):
    name = name_generator()
    fullname = mnt_dir + "/" + name
    with open(pjoin(src_dir, name), "wb") as fh:
        fh.write(b"hello")
    if cache_timeout:
        safe_sleep(cache_timeout + 1)
    assert name in os.listdir(mnt_dir)
    os.unlink(fullname)
    with pytest.raises(OSError) as exc_info:
        os.stat(fullname)
    assert exc_info.value.errno == errno.ENOENT
    assert name not in os.listdir(mnt_dir)
    assert name not in os.listdir(src_dir)


def tst_mkdir(mnt_dir):
    dirname = name_generator()
    fullname = mnt_dir + "/" + dirname
    os.mkdir(fullname)
    fstat = os.stat(fullname)
    assert stat.S_ISDIR(fstat.st_mode)
    assert os.listdir(fullname) == []
    assert fstat.st_nlink in (1, 2)
    assert dirname in os.listdir(mnt_dir)


def tst_rmdir(src_dir, mnt_dir, cache_timeout):
    name = name_generator()
    fullname = mnt_dir + "/" + name
    os.mkdir(pjoin(src_dir, name))
    if cache_timeout:
        safe_sleep(cache_timeout + 1)
    assert name in os.listdir(mnt_dir)
    os.rmdir(fullname)
    with pytest.raises(OSError) as exc_info:
        os.stat(fullname)
    assert exc_info.value.errno == errno.ENOENT
    assert name not in os.listdir(mnt_dir)
    assert name not in os.listdir(src_dir)


def tst_rename(mnt_dir):
    src_name = pjoin(mnt_dir, name_generator())
    dst_name = pjoin(mnt_dir, name_generator())
    data = b"rename test data\n"

    with open(src_name, "wb") as fh:
        fh.write(data)
    assert os.path.exists(src_name)

    os.rename(src_name, dst_name)

    assert not os.path.exists(src_name)
    assert os.path.basename(src_name) not in os.listdir(mnt_dir)
    assert os.path.basename(dst_name) in os.listdir(mnt_dir)
    with open(dst_name, "rb") as fh:
        assert fh.read() == data

    os.unlink(dst_name)


def tst_rename_over(mnt_dir):
    src_name = pjoin(mnt_dir, name_generator())
    dst_name = pjoin(mnt_dir, name_generator())
    src_data = b"source content\n"
    dst_data = b"destination content\n"

    with open(src_name, "wb") as fh:
        fh.write(src_data)
    with open(dst_name, "wb") as fh:
        fh.write(dst_data)

    os.rename(src_name, dst_name)

    assert not os.path.exists(src_name)
    assert os.path.basename(src_name) not in os.listdir(mnt_dir)
    with open(dst_name, "rb") as fh:
        assert fh.read() == src_data

    os.unlink(dst_name)


def tst_rename_noreplace(mnt_dir):
    # macFUSE's FSKit backend sets RENAME_NOREPLACE on every rename to a new
    # name. The kernel rejects a target it can see, so that is not tested here.
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = pjoin(mnt_dir, name_generator()), pjoin(mnt_dir, name_generator())
    with open(src, "wb") as fh:
        fh.write(b"old\n")
    # AT_FDCWD, RENAME_NOREPLACE
    if libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1):
        raise OSError(ctypes.get_errno(), "renameat2")
    assert not os.path.exists(src)
    with open(dst, "rb") as fh:
        assert fh.read() == b"old\n"
    os.unlink(dst)


def tst_chmod(mnt_dir):
    filename = pjoin(mnt_dir, name_generator())
    with open(filename, "wb") as fh:
        fh.write(b"chmod test\n")

    os.chmod(filename, 0o644)
    fstat = os.stat(filename)
    assert stat.S_IMODE(fstat.st_mode) == 0o644

    os.chmod(filename, 0o755)
    fstat = os.stat(filename)
    assert stat.S_IMODE(fstat.st_mode) == 0o755

    os.unlink(filename)


def tst_fsync(src_dir, mnt_dir):
    name = name_generator()
    mnt_name = pjoin(mnt_dir, name)
    src_name = pjoin(src_dir, name)
    data = b"fsync test data\n"

    fd = os.open(mnt_name, os.O_CREAT | os.O_WRONLY)
    try:
        os.write(fd, data)
        os.fsync(fd)
        # Read from backing store while fd is still open, before
        # close/release has a chance to flush
        with open(src_name, "rb") as fh:
            assert fh.read() == data
    finally:
        os.close(fd)

    os.unlink(mnt_name)


def tst_symlink(mnt_dir):
    linkname = name_generator()
    fullname = mnt_dir + "/" + linkname
    os.symlink("/imaginary/dest", fullname)
    fstat = os.lstat(fullname)
    assert stat.S_ISLNK(fstat.st_mode)
    assert os.readlink(fullname) == "/imaginary/dest"
    assert fstat.st_nlink == 1
    assert linkname in os.listdir(mnt_dir)

    # Relative symlink without .. should also work
    linkname2 = name_generator()
    fullname2 = mnt_dir + "/" + linkname2
    os.symlink("subdir/file", fullname2)
    assert os.readlink(fullname2) == "subdir/file"

    os.unlink(fullname)
    assert linkname not in os.listdir(mnt_dir)


def tst_create(mnt_dir):
    name = name_generator()
    fullname = pjoin(mnt_dir, name)
    with pytest.raises(OSError) as exc_info:
        os.stat(fullname)
    assert exc_info.value.errno == errno.ENOENT
    assert name not in os.listdir(mnt_dir)

    fd = os.open(fullname, os.O_CREAT | os.O_RDWR)
    os.close(fd)

    assert name in os.listdir(mnt_dir)
    fstat = os.lstat(fullname)
    assert stat.S_ISREG(fstat.st_mode)
    assert fstat.st_nlink == 1
    assert fstat.st_size == 0


def tst_chown(mnt_dir):
    filename = pjoin(mnt_dir, name_generator())
    os.mkdir(filename)
    fstat = os.lstat(filename)
    uid = fstat.st_uid
    gid = fstat.st_gid

    uid_new = uid + 1
    os.chown(filename, uid_new, -1)
    fstat = os.lstat(filename)
    assert fstat.st_uid == uid_new
    assert fstat.st_gid == gid

    gid_new = gid + 1
    os.chown(filename, -1, gid_new)
    fstat = os.lstat(filename)
    assert fstat.st_uid == uid_new
    assert fstat.st_gid == gid_new


def tst_open_read(src_dir, mnt_dir):
    name = name_generator()
    with open(pjoin(src_dir, name), "wb") as fh_out, open(TEST_FILE, "rb") as fh_in:
        shutil.copyfileobj(fh_in, fh_out)

    assert filecmp.cmp(pjoin(mnt_dir, name), TEST_FILE, False)


def tst_open_write(src_dir, mnt_dir):
    name = name_generator()
    fd = os.open(pjoin(src_dir, name), os.O_CREAT | os.O_RDWR)
    os.close(fd)
    fullname = pjoin(mnt_dir, name)
    with open(fullname, "wb") as fh_out, open(TEST_FILE, "rb") as fh_in:
        shutil.copyfileobj(fh_in, fh_out)

    assert filecmp.cmp(fullname, TEST_FILE, False)


def tst_append(src_dir, mnt_dir):
    name = name_generator()
    os_create(pjoin(src_dir, name))
    fullname = pjoin(mnt_dir, name)
    with os_open(fullname, os.O_WRONLY) as fd:
        os.write(fd, b"foo\n")
    with os_open(fullname, os.O_WRONLY | os.O_APPEND) as fd:
        os.write(fd, b"bar\n")

    with open(fullname, "rb") as fh:
        assert fh.read() == b"foo\nbar\n"


def tst_seek(src_dir, mnt_dir):
    name = name_generator()
    os_create(pjoin(src_dir, name))
    fullname = pjoin(mnt_dir, name)
    with os_open(fullname, os.O_WRONLY) as fd:
        os.lseek(fd, 1, os.SEEK_SET)
        os.write(fd, b"foobar\n")
    with os_open(fullname, os.O_WRONLY) as fd:
        os.lseek(fd, 4, os.SEEK_SET)
        os.write(fd, b"com")

    with open(fullname, "rb") as fh:
        assert fh.read() == b"\0foocom\n"


def tst_open_unlink(mnt_dir):
    name = pjoin(mnt_dir, name_generator())
    data1 = b"foo"
    data2 = b"bar"
    fullname = pjoin(mnt_dir, name)
    with open(fullname, "wb+", buffering=0) as fh:
        fh.write(data1)
        os.unlink(fullname)
        with pytest.raises(OSError) as exc_info:
            os.stat(fullname)
        assert exc_info.value.errno == errno.ENOENT
        assert name not in os.listdir(mnt_dir)
        fh.write(data2)
        fh.seek(0)
        assert fh.read() == data1 + data2


def tst_statvfs(src_dir, mnt_dir):
    vfs = os.statvfs(mnt_dir)
    ref = os.statvfs(src_dir)
    # When the server supports statvfs@openssh.com, values should
    # match the backing store. Otherwise sshfs returns synthetic
    # values that still pass the loose checks.
    if vfs.f_bsize == ref.f_bsize:
        assert vfs.f_frsize == ref.f_frsize
        assert vfs.f_blocks == ref.f_blocks
        assert vfs.f_namemax == ref.f_namemax
    else:
        assert vfs.f_bsize > 0
        assert vfs.f_blocks > 0
        assert vfs.f_namemax > 0


def tst_open_writeonly_read(mnt_dir):
    name = pjoin(mnt_dir, name_generator())
    fd = os.open(name, os.O_CREAT | os.O_WRONLY)
    try:
        os.write(fd, b"hello")
        with pytest.raises(OSError) as exc_info:
            os.read(fd, 10)
        assert exc_info.value.errno == errno.EBADF
    finally:
        os.close(fd)
    os.unlink(name)


def tst_access(mnt_dir):
    filename = pjoin(mnt_dir, name_generator())
    with open(filename, "wb") as fh:
        fh.write(b"test")
    os.chmod(filename, 0o644)
    assert os.access(filename, os.R_OK)
    if os.getuid() != 0:
        assert not os.access(filename, os.X_OK)
    os.unlink(filename)


def tst_mkdir_exist(mnt_dir):
    name = name_generator()
    fullname = pjoin(mnt_dir, name)
    os.mkdir(fullname)
    with pytest.raises(OSError) as exc_info:
        os.mkdir(fullname)
    assert exc_info.value.errno == errno.EEXIST
    os.rmdir(fullname)


def tst_readdir_repeated(mnt_dir):
    dirname = pjoin(mnt_dir, name_generator())
    os.mkdir(dirname)
    names = []
    for i in range(5):
        n = name_generator()
        names.append(n)
        with open(pjoin(dirname, n), "wb") as fh:
            fh.write(b"x")

    # Verify repeated directory listings return consistent results
    listing1 = sorted(os.listdir(dirname))
    listing2 = sorted(os.listdir(dirname))
    assert listing1 == sorted(names)
    assert listing1 == listing2

    for n in names:
        os.unlink(pjoin(dirname, n))
    os.rmdir(dirname)


def tst_rename_sibling(mnt_dir):
    # Verify renaming one file doesn't break access to a sibling
    name_a = pjoin(mnt_dir, name_generator())
    name_b = pjoin(mnt_dir, name_generator())
    name_c = pjoin(mnt_dir, name_generator())

    with open(name_a, "wb") as fh:
        fh.write(b"aaa")
    with open(name_b, "wb") as fh:
        fh.write(b"bbb")

    os.rename(name_a, name_c)

    assert not os.path.exists(name_a)
    assert os.path.exists(name_b)
    with open(name_b, "rb") as fh:
        assert fh.read() == b"bbb"

    os.unlink(name_b)
    os.unlink(name_c)


def tst_rename_open_release(mnt_dir):
    src = pjoin(mnt_dir, name_generator())
    dst = pjoin(mnt_dir, name_generator())

    fd = os.open(src, os.O_CREAT | os.O_RDWR)
    try:
        os.write(fd, b"data")
        os.rename(src, dst)
    finally:
        os.close(fd)

    assert not os.path.exists(src)
    with open(dst, "rb") as fh:
        assert fh.read() == b"data"
    os.unlink(dst)


def tst_rewinddir_after_rename(src_dir, mnt_dir):
    # Open directory streams must follow a rename, not the old path
    name = name_generator()
    old, new = pjoin(mnt_dir, name), pjoin(mnt_dir, name_generator())
    names = {name_generator() for _ in range(5)}
    os.mkdir(pjoin(src_dir, name))
    for n in names:
        open(pjoin(src_dir, name, n), "wb").close()

    rewound = os.open(old, os.O_RDONLY | os.O_DIRECTORY)
    unread = os.open(old, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert set(os.listdir(rewound)) == names
        os.rename(old, new)
        os.mkdir(old)
        open(pjoin(old, "marker"), "wb").close()
        open(pjoin(new, "fresh"), "wb").close()
        names.add("fresh")
        # Rewind before reading unread, which would refill the dir cache
        os.lseek(rewound, 0, os.SEEK_SET)
        assert set(os.listdir(rewound)) == names
        assert set(os.listdir(unread)) == names
    finally:
        os.close(rewound)
        os.close(unread)
    shutil.rmtree(old)
    shutil.rmtree(new)


def tst_link(mnt_dir, cache_timeout):
    name1 = pjoin(mnt_dir, name_generator())
    name2 = pjoin(mnt_dir, name_generator())
    shutil.copyfile(TEST_FILE, name1)
    assert filecmp.cmp(name1, TEST_FILE, False)

    fstat1 = os.lstat(name1)
    assert fstat1.st_nlink == 1

    os.link(name1, name2)

    # The link operation changes st_ctime, and if we're unlucky
    # the kernel will keep the old value cached for name1, and
    # retrieve the new value for name2 (at least, this is the only
    # way I can explain the test failure). To avoid this problem,
    # we need to wait until the cached value has expired.
    if cache_timeout:
        safe_sleep(cache_timeout)

    fstat1 = os.lstat(name1)
    fstat2 = os.lstat(name2)
    for attr in (
        "st_mode",
        "st_dev",
        "st_uid",
        "st_gid",
        "st_size",
        "st_atime",
        "st_mtime",
        "st_ctime",
    ):
        assert getattr(fstat1, attr) == getattr(fstat2, attr)
    assert os.path.basename(name2) in os.listdir(mnt_dir)
    assert filecmp.cmp(name1, name2, False)

    os.unlink(name2)

    assert os.path.basename(name2) not in os.listdir(mnt_dir)
    with pytest.raises(FileNotFoundError):
        os.lstat(name2)
    if cache_timeout:
        safe_sleep(cache_timeout + 1)
    fstat1 = os.lstat(name1)
    assert fstat1.st_nlink == 1

    os.unlink(name1)


def tst_readdir(src_dir, mnt_dir):
    newdir = name_generator()
    src_newdir = pjoin(src_dir, newdir)
    mnt_newdir = pjoin(mnt_dir, newdir)
    file_ = src_newdir + "/" + name_generator()
    subdir = src_newdir + "/" + name_generator()
    subfile = subdir + "/" + name_generator()

    os.mkdir(src_newdir)
    shutil.copyfile(TEST_FILE, file_)
    os.mkdir(subdir)
    shutil.copyfile(TEST_FILE, subfile)

    listdir_is = os.listdir(mnt_newdir)
    listdir_is.sort()
    listdir_should = [os.path.basename(file_), os.path.basename(subdir)]
    listdir_should.sort()
    assert listdir_is == listdir_should

    os.unlink(file_)
    os.unlink(subfile)
    os.rmdir(subdir)
    os.rmdir(src_newdir)


def tst_truncate_path(mnt_dir):
    assert len(TEST_DATA) > 1024

    filename = pjoin(mnt_dir, name_generator())
    with open(filename, "wb") as fh:
        fh.write(TEST_DATA)

    fstat = os.stat(filename)
    size = fstat.st_size
    assert size == len(TEST_DATA)

    # Add zeros at the end
    os.truncate(filename, size + 1024)
    assert os.stat(filename).st_size == size + 1024
    with open(filename, "rb") as fh:
        assert fh.read(size) == TEST_DATA
        assert fh.read(1025) == b"\0" * 1024

    # Truncate data
    os.truncate(filename, size - 1024)
    assert os.stat(filename).st_size == size - 1024
    with open(filename, "rb") as fh:
        assert fh.read(size) == TEST_DATA[: size - 1024]

    # Truncate to zero
    os.truncate(filename, 0)
    assert os.stat(filename).st_size == 0

    os.unlink(filename)


def tst_truncate_fd(mnt_dir):
    assert len(TEST_DATA) > 1024
    with NamedTemporaryFile("w+b", 0, dir=mnt_dir) as fh:
        fd = fh.fileno()
        fh.write(TEST_DATA)
        fstat = os.fstat(fd)
        size = fstat.st_size
        assert size == len(TEST_DATA)

        # Add zeros at the end
        os.ftruncate(fd, size + 1024)
        assert os.fstat(fd).st_size == size + 1024
        fh.seek(0)
        assert fh.read(size) == TEST_DATA
        assert fh.read(1025) == b"\0" * 1024

        # Truncate data
        os.ftruncate(fd, size - 1024)
        assert os.fstat(fd).st_size == size - 1024
        fh.seek(0)
        assert fh.read(size) == TEST_DATA[: size - 1024]

        # Truncate to zero via fd
        os.ftruncate(fd, 0)
        assert os.fstat(fd).st_size == 0


def tst_utimens(mnt_dir, tol=0):
    filename = pjoin(mnt_dir, name_generator())
    os.mkdir(filename)
    fstat = os.lstat(filename)

    atime = fstat.st_atime + 42.28
    mtime = fstat.st_mtime - 42.23
    if sys.version_info < (3, 3):
        os.utime(filename, (atime, mtime))
    else:
        atime_ns = fstat.st_atime_ns + int(42.28 * 1e9)
        mtime_ns = fstat.st_mtime_ns - int(42.23 * 1e9)
        os.utime(filename, None, ns=(atime_ns, mtime_ns))

    fstat = os.lstat(filename)

    assert abs(fstat.st_atime - atime) < tol
    assert abs(fstat.st_mtime - mtime) < tol
    if sys.version_info >= (3, 3):
        assert abs(fstat.st_atime_ns - atime_ns) < tol * 1e9
        assert abs(fstat.st_mtime_ns - mtime_ns) < tol * 1e9


def tst_utimens_now(mnt_dir):
    fullname = pjoin(mnt_dir, name_generator())

    fd = os.open(fullname, os.O_CREAT | os.O_RDWR)
    os.close(fd)
    os.utime(fullname, None)

    fstat = os.lstat(fullname)
    # We should get now-timestamps
    assert fstat.st_atime != 0
    assert fstat.st_mtime != 0


def tst_utimens_omit(mnt_dir):
    # Updating only the access time (UTIME_OMIT for mtime) must leave the
    # modification time alone instead of setting it to "now".
    fullname = pjoin(mnt_dir, name_generator())

    fd = os.open(fullname, os.O_CREAT | os.O_RDWR)
    os.close(fd)
    old = int(os.lstat(fullname).st_mtime) - 1000
    os.utime(fullname, (old, old))

    subprocess.check_call(["touch", "-a", fullname])

    fstat = os.lstat(fullname)
    assert fstat.st_mtime == old
    assert fstat.st_atime > old


def tst_passthrough(src_dir, mnt_dir, cache_timeout):
    name = name_generator()
    src_name = pjoin(src_dir, name)
    mnt_name = pjoin(mnt_dir, name)
    assert name not in os.listdir(src_dir)
    assert name not in os.listdir(mnt_dir)
    with open(src_name, "w") as fh:
        fh.write("Hello, world")
    assert name in os.listdir(src_dir)
    if cache_timeout:
        safe_sleep(cache_timeout + 1)
    assert name in os.listdir(mnt_dir)
    src_st = os.stat(src_name)
    mnt_st = os.stat(mnt_name)
    assert src_st.st_size == mnt_st.st_size
    assert src_st.st_uid == mnt_st.st_uid
    assert src_st.st_gid == mnt_st.st_gid
    assert abs(src_st.st_mtime - mnt_st.st_mtime) <= 1

    name = name_generator()
    src_name = pjoin(src_dir, name)
    mnt_name = pjoin(mnt_dir, name)
    assert name not in os.listdir(src_dir)
    assert name not in os.listdir(mnt_dir)
    with open(mnt_name, "w") as fh:
        fh.write("Hello, world")
    assert name in os.listdir(src_dir)
    if cache_timeout:
        safe_sleep(cache_timeout + 1)
    assert name in os.listdir(mnt_dir)
    src_st = os.stat(src_name)
    mnt_st = os.stat(mnt_name)
    assert src_st.st_size == mnt_st.st_size
    assert src_st.st_uid == mnt_st.st_uid
    assert src_st.st_gid == mnt_st.st_gid
    assert abs(src_st.st_mtime - mnt_st.st_mtime) <= 1


def _check_ssh_localhost():
    try:
        res = subprocess.call(
            ["ssh", "-o", "StrictHostKeyChecking=no",
             "-o", "KbdInteractiveAuthentication=no",
             "-o", "ChallengeResponseAuthentication=no",
             "-o", "PasswordAuthentication=no",
             "localhost", "--", "true"],
            stdin=subprocess.DEVNULL, timeout=10,
        )
    except subprocess.TimeoutExpired:
        res = 1
    if res != 0:
        pytest.fail("Unable to ssh into localhost without password prompt.")


_mount_ctr = [0]


def _mount_sshfs(tmpdir, extra_opts=None):
    """Helper to mount sshfs with custom options. Returns (mount_process, mnt_dir, src_dir)."""
    _check_ssh_localhost()
    _mount_ctr[0] += 1
    mnt_dir = str(tmpdir.mkdir(f"mnt{_mount_ctr[0]}"))
    src_dir = str(tmpdir.mkdir(f"src{_mount_ctr[0]}"))

    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"),
        "-f",
        f"localhost:{src_dir}",
        mnt_dir,
        "-o", "entry_timeout=0",
        "-o", "attr_timeout=0",
    ]
    if extra_opts:
        for opt in extra_opts:
            cmdline += ["-o", opt]

    new_env = dict(os.environ)
    new_env["G_DEBUG"] = "fatal-warnings"

    mount_process = subprocess.Popen(cmdline, env=new_env)
    try:
        wait_for_mount(mount_process, mnt_dir)
    except:
        cleanup(mount_process, mnt_dir)
        raise
    return mount_process, mnt_dir, src_dir


def test_disable_hardlink(tmpdir, capfd):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)

    # Control: verify hardlinks work without disable_hardlink.
    # If the server lacks the extension, skip this test entirely.
    mount_process, mnt_dir, src_dir = _mount_sshfs(tmpdir, [])
    try:
        name1 = pjoin(mnt_dir, name_generator())
        name2 = pjoin(mnt_dir, name_generator())
        with open(name1, "wb") as fh:
            fh.write(b"test")
        try:
            os.link(name1, name2)
        except OSError:
            os.unlink(name1)
            pytest.skip("server does not support hardlink extension")
        os.unlink(name2)
        os.unlink(name1)
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)

    # Now test with disable_hardlink — links should fail
    mount_process, mnt_dir, src_dir = _mount_sshfs(tmpdir, ["disable_hardlink"])
    try:
        name1 = pjoin(mnt_dir, name_generator())
        name2 = pjoin(mnt_dir, name_generator())
        with open(name1, "wb") as fh:
            fh.write(b"test")
        with pytest.raises(OSError) as exc_info:
            os.link(name1, name2)
        assert exc_info.value.errno in (errno.ENOSYS, errno.EPERM)
        os.unlink(name1)
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


def test_idmap_file_chown_one_id(tmpdir, capfd):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()
    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))
    open(pjoin(src_dir, "file"), "w").close()
    st = os.stat(pjoin(src_dir, "file"))
    uid, gid = st.st_uid, st.st_gid

    # The maps cover only the owner and group of the file
    opts = ["idmap=file"]
    for opt, name, num in (
        ("uidfile", pwd.getpwuid(uid).pw_name, uid),
        ("gidfile", grp.getgrgid(gid).gr_name, gid),
    ):
        mapfile = tmpdir.join(opt)
        mapfile.write(f"{name}:{num}\n")
        mapfile.chmod(0o600)
        opts.append(f"{opt}={mapfile}")
    if uid != 0:
        tmpdir.join("uidfile").write("root:0\n", mode="a")

    with _sshfs_mount(src_dir, mnt_dir, opts):
        path = pjoin(mnt_dir, "file")
        # chown() passes -1 for the ID that is to be left alone
        os.chown(path, uid, -1)
        os.chown(path, -1, gid)

        # An ID that is missing from its map is still refused, and the server
        # refuses to give a file away.  Programs ignore EPERM, but not EACCES.
        refused = [(uid + 1, -1), (-1, gid + 1)]
        if uid != 0:
            refused.append((0, -1))
        for ids in refused:
            with pytest.raises(OSError) as exc_info:
                os.chown(path, *ids)
            assert exc_info.value.errno == errno.EPERM


def test_follow_symlinks(tmpdir, capfd):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    mount_process, mnt_dir, src_dir = _mount_sshfs(tmpdir, ["follow_symlinks"])
    try:
        target_name = name_generator()
        target = pjoin(src_dir, target_name)
        with open(target, "wb") as fh:
            fh.write(b"symlink target data")

        link = pjoin(src_dir, name_generator())
        os.symlink(target_name, link)

        mnt_link = pjoin(mnt_dir, os.path.basename(link))
        # With follow_symlinks, stat should return the target's attributes
        # and the entry should appear as a regular file, not a symlink
        fstat = os.lstat(mnt_link)
        assert stat.S_ISREG(fstat.st_mode)
        with open(mnt_link, "rb") as fh:
            assert fh.read() == b"symlink target data"

        # A dangling symlink looks absent through follow_symlinks, so the
        # kernel lets RENAME_NOREPLACE through and sshfs must refuse it.
        libc = ctypes.CDLL(None, use_errno=True)
        dangling = name_generator()
        os.symlink("missing", pjoin(src_dir, dangling))
        with pytest.raises(FileNotFoundError):
            os.lstat(pjoin(mnt_dir, dangling))
        # AT_FDCWD, RENAME_NOREPLACE
        ret = libc.renameat2(
            -100, os.fsencode(mnt_link), -100, os.fsencode(pjoin(mnt_dir, dangling)), 1
        )
        assert ret == -1 and ctypes.get_errno() == errno.EEXIST
        assert os.readlink(pjoin(src_dir, dangling)) == "missing"
        assert os.readlink(link) == target_name
        os.unlink(pjoin(src_dir, dangling))

        # Setting a time through the link changes the target
        os.utime(mnt_link, (1000000, 1000000))
        assert os.stat(target).st_mtime == 1000000

        # A genuinely absent target is still renamed
        fresh, moved = name_generator(), name_generator()
        os.symlink(target_name, pjoin(src_dir, fresh))
        ret = libc.renameat2(
            -100,
            os.fsencode(pjoin(mnt_dir, fresh)),
            -100,
            os.fsencode(pjoin(mnt_dir, moved)),
            1,
        )
        assert ret == 0
        assert os.readlink(pjoin(src_dir, moved)) == target_name
        os.unlink(pjoin(src_dir, moved))

        os.unlink(link)
        os.unlink(target)
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


def _skip_without_lsetstat(server):
    with subprocess.Popen([server], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as sftp:
        sftp.stdin.write(struct.pack(">IBI", 5, 1, 3))  # INIT, version 3
        sftp.stdin.flush()  # stdin stays open, or the server may exit unheard
        (size,) = struct.unpack(">I", sftp.stdout.read(4))
        if b"lsetstat@openssh.com" not in sftp.stdout.read(size):
            pytest.skip("server without lsetstat")


def test_symlink_setattr_with_lsetstat(tmpdir, capfd):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)

    server = _find_sftp_server()
    _skip_without_lsetstat(server)

    # the kernel keeps what it knows, for the replaced file below
    mount_process, mnt_dir, src_dir = _mount_sshfs(
        tmpdir, [f"sftp_server={server}", "entry_timeout=60", "attr_timeout=60"]
    )
    try:
        target = pjoin(src_dir, "target")
        with open(target, "wb"):
            pass
        os.utime(target, (1000000, 1000000))
        os.symlink("target", pjoin(src_dir, "link"))
        os.symlink("missing", pjoin(src_dir, "dangling"))
        ctime = os.stat(target).st_ctime_ns
        safe_sleep(0.1)

        for name in ("link", "dangling"):
            path = pjoin(mnt_dir, name)
            os.chown(path, os.getuid(), os.getgid(), follow_symlinks=False)
            os.utime(path, (2000000, 2000000), follow_symlinks=False)
            assert os.lstat(pjoin(src_dir, name)).st_mtime == 2000000

        if os.getuid() != 0:
            # A change the server denies is no error for a link
            os.chown(pjoin(mnt_dir, "link"), 0, -1, follow_symlinks=False)
            assert os.lstat(pjoin(src_dir, "link")).st_uid == os.getuid()

        # Only one of the two times, the other one is kept
        subprocess.check_call(["touch", "-h", "-m", pjoin(mnt_dir, "link")])
        st = os.lstat(pjoin(src_dir, "link"))
        assert st.st_atime == 2000000 and st.st_mtime != 2000000

        if sys.platform != "linux":  # which can't ask for the mode of a link
            mode = os.stat(target).st_mode
            os.chmod(pjoin(mnt_dir, "link"), 0o700, follow_symlinks=False)
            assert os.stat(target).st_mode == mode

        # A file that is replaced with a link on the server: the times are the
        # link's, though the kernel may report that the type changed
        name = pjoin(src_dir, "file")
        with open(name, "wb"):
            pass
        os.stat(pjoin(mnt_dir, "file"))
        os.unlink(name)
        os.symlink("target", name)
        try:
            os.utime(pjoin(mnt_dir, "file"), (3000000, 3000000))
        except OSError:
            pass
        assert os.lstat(name).st_mtime == 3000000

        st = os.stat(target)
        assert (st.st_mtime, st.st_ctime_ns) == (1000000, ctime)
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


# Passes everything between sshfs and sftp-server, but holds back requests of a
# type while a file "request<type>" exists in the hold directory, and replies
# while "reply<type>" does.  A file with ".held" appended shows that there is one.
# A request of a type with a "request<type>.drop" file cuts the connection.
HOLDING_SERVER = """#!{python}
import os, struct, subprocess, sys, time

def forward(src, dst, name):
    while True:
        head = src.read(4)
        if len(head) < 4:
            break
        body = src.read(struct.unpack(">I", head)[0])
        hold = os.path.join({hold_dir!r}, name + str(body[0]))
        if name == "request" and os.path.exists(hold + ".drop"):
            break
        if os.path.exists(hold):
            open(hold + ".held", "w").close()
            deadline = time.time() + 30
            while os.path.exists(hold):
                if time.time() > deadline:
                    os._exit(1)
                time.sleep(0.01)
        # Two numbers in this file limit the size of each READ, and make the
        # 4096 bytes at the second one unreadable.  It logs the offsets, too.
        faults = os.path.join({hold_dir!r}, "read_faults")
        if name + str(body[0]) == "request5" and os.path.exists(faults):
            limit, bad = map(int, open(faults).read().split())
            offset, size = struct.unpack(">QI", body[-12:])
            with open(faults + ".log", "a") as fh:
                fh.write(str(offset) + "\\n")
            if bad <= offset < bad + 4096:  # a wrong handle, so that it fails
                body = body[:9] + struct.pack(">i", -1) + body[13:]
            elif offset < bad:
                size = min(size, limit, bad - offset)
                body = body[:-12] + struct.pack(">QI", offset, size)
        # Point every lsetstat at a path that isn't there, so that the server
        # answers "no such file", as some servers always do
        refuse = os.path.join({hold_dir!r}, "refuse_lsetstat")
        if body[9:29] == b"lsetstat@openssh.com" and os.path.exists(refuse):
            end = 33 + struct.unpack(">I", body[29:33])[0]
            body = body[:29] + struct.pack(">I", 8) + b"/nowhere" + body[end:]
            head = struct.pack(">I", len(body))
        dst.write(head + body)
        dst.flush()

server = subprocess.Popen([{server!r}], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
if os.fork() == 0:
    server.stdin.close()
    forward(server.stdout, sys.stdout.buffer, "reply")
    os._exit(0)
forward(sys.stdin.buffer, server.stdin, "request")
server.stdin.close()
os.wait()
"""


class Hold:
    """Holds back one type of SFTP request or reply"""

    def __init__(self, hold_dir, what):
        self.path = str(hold_dir.join(what))
        open(self.path, "w").close()

    def wait(self):
        deadline = time.time() + 30
        while not os.path.exists(self.path + ".held"):
            assert time.time() < deadline, "nothing to hold"
            time.sleep(0.01)

    def release(self):
        if os.path.exists(self.path):
            os.unlink(self.path)


def _find_sftp_server():
    for server in (
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/libexec/sftp-server",
        "/usr/lib/ssh/sftp-server",
    ):
        if os.path.exists(server):
            return server
    pytest.skip("sftp-server not found")


@contextmanager
def _holding_mount(tmpdir, capfd, options=()):
    """Mount through HOLDING_SERVER

    There are two connections, because one that is held blocks everything on it.
    """
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    server = _find_sftp_server()

    hold_dir = tmpdir.mkdir("hold")
    script = tmpdir.join("holding_server")
    script.write(
        HOLDING_SERVER.format(
            python=sys.executable, server=server, hold_dir=str(hold_dir)
        )
    )
    script.chmod(0o755)

    mount_process, mnt_dir, src_dir = _mount_sshfs(
        tmpdir, ["max_conns=2", f"sftp_server={script}", *options]
    )
    try:
        yield mnt_dir, src_dir, hold_dir
        # Unmounting drops a RELEASE that sshfs hasn't read yet. It has read
        # them all once it answers a later request, even with an error.
        with suppress(OSError):
            os.statvfs(mnt_dir)
    except Exception:
        shutil.rmtree(str(hold_dir))
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


def test_symlink_setattr_with_refused_lsetstat(tmpdir, capfd):
    _skip_without_lsetstat(_find_sftp_server())
    with _holding_mount(tmpdir, capfd) as (mnt_dir, src_dir, hold_dir):
        target = pjoin(src_dir, "target")
        with open(target, "wb"):
            pass
        os.symlink("target", pjoin(src_dir, "link"))
        hold_dir.join("refuse_lsetstat").ensure()

        # What is not a link is set as before
        os.utime(pjoin(mnt_dir, "target"), (1000000, 1000000))
        assert os.stat(target).st_mtime == 1000000

        # and a link is left alone, without an error
        os.utime(pjoin(mnt_dir, "link"), (2000000,) * 2, follow_symlinks=False)
        assert os.stat(target).st_mtime == 1000000


def _start_held_listing(mnt_dir, hold_dir):
    """List mnt_dir in a thread, return once the server's reply is held"""
    hold = Hold(hold_dir, "reply104")  # SSH_FXP_NAME
    pool = ThreadPoolExecutor(1)
    listing = pool.submit(os.listdir, mnt_dir)
    pool.shutdown(wait=False)
    hold.wait()
    return hold, listing


def test_changes_overtake_listing(tmpdir, capfd):
    with _holding_mount(tmpdir, capfd) as (mnt_dir, src_dir, hold_dir):
        names = [name_generator() for _ in range(3)]
        for name in names:
            with open(pjoin(src_dir, name), "wb") as fh:
                fh.write(b"x" * 1000)
            os.chmod(pjoin(src_dir, name), 0o644)
        chmodded, truncated, reopened = (pjoin(mnt_dir, name) for name in names)
        for path in (chmodded, truncated, reopened):
            assert os.lstat(path).st_size == 1000

        hold, listing = _start_held_listing(mnt_dir, hold_dir)
        os.chmod(chmodded, 0o600)
        os.truncate(truncated, 10)
        os.close(os.open(reopened, os.O_WRONLY | os.O_TRUNC))
        hold.release()  # the old attributes arrive now
        assert set(names) <= set(listing.result(timeout=30))

        assert stat.S_IMODE(os.lstat(chmodded).st_mode) == 0o600
        assert os.lstat(truncated).st_size == 10
        assert os.lstat(reopened).st_size == 0


def test_listing_overtakes_queued_write(tmpdir, capfd):
    with _holding_mount(tmpdir, capfd) as (mnt_dir, src_dir, hold_dir):
        name = name_generator()
        with open(pjoin(src_dir, name), "wb") as fh:
            fh.write(b"x")
        mnt_name = pjoin(mnt_dir, name)

        # The listing goes over the other connection and has the old size.  It
        # arrives before the write is done in the first round, and after the
        # file is closed in the second.
        size = 1
        for late_reply in (False, True):
            os.mkdir(pjoin(mnt_dir, name_generator()))  # forget the listing
            writes = Hold(hold_dir, "request6")  # SSH_FXP_WRITE
            fd = os.open(mnt_name, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(fd, b"y" * 1000)  # queued, the server has not seen it
                size += 1000
                if late_reply:
                    hold, listing = _start_held_listing(mnt_dir, hold_dir)
                else:
                    assert name in os.listdir(mnt_dir)
                    writes.release()
                    assert os.lstat(mnt_name).st_size == size
            finally:
                writes.release()
                os.close(fd)  # waits for the write
            if late_reply:
                hold.release()
                assert name in listing.result(timeout=30)
            assert os.lstat(mnt_name).st_size == size


def test_relisting_overtakes_queued_write(tmpdir, capfd):
    # Let the first listing drain. Otherwise pending READDIRs can send
    # the next listdir's stat to the connection blocked by the write.
    options = ["sync_readdir"]
    with _holding_mount(tmpdir, capfd, options) as (mnt_dir, src_dir, hold_dir):
        name = name_generator()
        with open(pjoin(src_dir, name), "wb") as fh:
            fh.write(b"x")
        mnt_name = pjoin(mnt_dir, name)

        fd = os.open(mnt_name, os.O_WRONLY | os.O_APPEND)
        # Opened after the file, so it gets the other connection
        dir_fd = os.open(mnt_dir, os.O_RDONLY)
        writes = None
        try:
            assert name in os.listdir(dir_fd)
            os.mkdir(pjoin(mnt_dir, name_generator()))  # forget the listing
            writes = Hold(hold_dir, "request6")  # SSH_FXP_WRITE
            os.write(fd, b"y" * 1000)  # queued, the server has not seen it
            assert name in os.listdir(dir_fd)  # starts over, like rewinddir()
            writes.release()
            assert os.lstat(mnt_name).st_size == 1001
        finally:
            if writes:
                writes.release()
            os.close(dir_fd)
            os.close(fd)


@pytest.mark.parametrize("direct_io", [False, True])
def test_failed_and_short_reads(tmpdir, capfd, direct_io):
    """Neither may look like the end of the file"""

    data = os.urandom(300012)
    complete = [data[i : i + 65536] for i in range(0, len(data), 65536)] + [b""]
    options = ["dir_cache=no"] + ["direct_io"] * direct_io
    with _holding_mount(tmpdir, capfd, options) as (mnt_dir, src_dir, hold_dir):

        def read_file(limit=1 << 20, bad=1 << 40, size_at_open=len(data)):
            """Returns what each read() got, and the error"""
            name = name_generator()
            hold_dir.join("new").write(f"{limit} {bad}")
            os.rename(hold_dir.join("new"), hold_dir.join("read_faults"))
            with open(pjoin(src_dir, name), "wb", buffering=0) as src:
                src.write(data[:size_at_open])
                with open(pjoin(mnt_dir, name), "rb", buffering=0) as fh:
                    src.write(data[size_at_open:])
                    deadline = time.time() + 30
                    while os.fstat(fh.fileno()).st_size != len(data):
                        assert time.time() < deadline
                        time.sleep(0.1)
                    pieces = []
                    try:
                        while not pieces or pieces[-1]:
                            pieces.append(fh.read(65536))
                    except OSError as exc:
                        return pieces, exc.errno
                    return pieces, None

        assert read_file() == (complete, None)
        if not direct_io:
            # No retry at EOF. Readahead may start beyond it.
            log = hold_dir.join("read_faults.log").read().split()
            assert log and str(len(data)) not in log

        assert read_file(limit=5000) == (complete, None)
        # at the start of a request, in its middle, at the start of a later part
        for bad in (0, 69 * 4096, 72 * 4096):
            pieces, err = read_file(bad=bad)
            assert err == errno.EIO
            assert data[:bad].startswith(b"".join(pieces))

        if direct_io:
            # The server sends one byte, then fails. Report the error
            # on the first read(), even if the caller never reads again.
            assert read_file(bad=1) == ([], errno.EIO)

            # Maybe a file in /proc, where another request could block
            pieces, err = read_file(limit=5000, size_at_open=0)
            assert pieces[0] == data[:5000]


@pytest.mark.parametrize("direct_io", [False, True])
def test_read_of_growing_file(tmpdir, capfd, direct_io):
    """Past the size from open(), a short reply is not followed up"""

    data = os.urandom(10000)
    options = ["dir_cache=no"] + ["direct_io"] * direct_io
    with _holding_mount(tmpdir, capfd, options) as (mnt_dir, src_dir, hold_dir):
        name = name_generator()
        with open(pjoin(src_dir, name), "wb", buffering=0) as src:
            src.write(data[:100])
            with open(pjoin(mnt_dir, name), "rb", buffering=0) as fh:
                src.write(data[100:])
                assert os.fstat(fh.fileno()).st_size == len(data)
                # A short reply stands for "nothing more has been written yet"
                hold_dir.join("read_faults").write(f"1000 {1 << 40}")
                assert os.pread(fh.fileno(), 4096, 0) == data[:1000]
                assert hold_dir.join("read_faults.log").read().split() == ["0"]


def test_listing_after_connection_loss(tmpdir, capfd):
    """An old directory handle must not see EOF from a different directory."""
    options = ["reconnect", "max_conns=1", "dir_cache=no", "direct_io"]
    with _holding_mount(tmpdir, capfd, options) as (mnt, src, hold):
        Path(src, "old").mkdir()
        Path(src, "empty").mkdir()
        Path(src, "old", "wanted").touch()
        Path(src, "f").write_bytes(b"x")
        dirs = []
        fd = None
        try:
            dirs.append(os.open(pjoin(mnt, "old"), os.O_RDONLY))
            fd = os.open(pjoin(mnt, "f"), os.O_RDONLY)
            drop = hold.join("request5.drop")
            drop.ensure()
            with suppress(OSError):
                os.read(fd, 1)
            drop.remove()
            dirs.append(os.open(pjoin(mnt, "empty"), os.O_RDONLY))
            assert os.listdir(dirs[1]) == []
            try:
                names = os.listdir(dirs[0])
            except OSError:
                pass
            else:
                assert names == ["wanted"]
        finally:
            for opened in dirs + ([fd] if fd is not None else []):
                with suppress(OSError):
                    os.close(opened)


def test_reopen_after_lost_connection(tmpdir, capfd):
    """A file that is still open must not tie its name to a lost connection"""
    options = ["reconnect", "max_conns=3"]
    with _holding_mount(tmpdir, capfd, options) as (mnt_dir, src_dir, hold_dir):
        path = pjoin(mnt_dir, "f")
        Path(src_dir, "f").write_bytes(b"x")
        fd = os.open(path, os.O_RDONLY)
        try:
            drop = hold_dir.join("request5.drop")  # disconnect on READ
            drop.ensure()
            with pytest.raises(OSError):
                os.read(fd, 1)
            drop.remove()
            os.chmod(path, 0o600)  # by name
            with open(path, "rb") as fh:  # and a second time
                assert fh.read() == b"x"
        finally:
            with suppress(OSError):
                os.close(fd)


def test_prefer_connected(tmpdir, capfd):
    """An idle connection with a file open beats reconnecting a lost one."""
    with _holding_mount(tmpdir, capfd, ["reconnect", "direct_io"]) as (mnt, src, hold):
        Path(src, "lost").write_bytes(b"x")
        with open(pjoin(mnt, "live"), "wb"):
            fd = os.open(pjoin(mnt, "lost"), os.O_RDONLY)  # other connection
            try:
                hold.join("request1.drop").ensure()  # refuse new SFTP sessions
                hold.join("request5.drop").ensure()  # disconnect on READ
                with pytest.raises(OSError) as exc:
                    os.read(fd, 1)
                assert exc.value.errno == errno.EIO
                os.mkdir(pjoin(mnt, "new"))
            finally:
                with suppress(OSError):
                    os.close(fd)


def test_open_during_reconnect(tmpdir, capfd):
    """Files and directories from before must not affect files opened after it

    The server gives out the same handles again on the new connection.
    """
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    pid_file = tmpdir.join("pid")
    script = tmpdir.join("sftp_server")
    script.write(f"#!/bin/sh\necho $$ > '{pid_file}'\nexec {_find_sftp_server()}\n")
    script.chmod(0o755)
    mount_process, mnt_dir, src_dir = _mount_sshfs(
        tmpdir, ["reconnect", "dir_cache=no", f"sftp_server={script}"]
    )
    dirs = []
    files = []
    new = []
    try:
        try:
            for i in range(3):
                os.mkdir(pjoin(src_dir, f"dir{i}"))
                Path(src_dir, f"dir{i}", "entry").touch()
                Path(src_dir, f"old{i}").write_bytes(b"old")
                dirs.append(os.open(pjoin(mnt_dir, f"dir{i}"), os.O_RDONLY))
                assert os.listdir(dirs[i]) == ["entry"]
                files.append(os.open(pjoin(mnt_dir, f"old{i}"), os.O_RDWR))

            os.kill(int(pid_file.read()), signal.SIGKILL)

            def is_connected(mnt_dir):
                with suppress(OSError):
                    return Path(mnt_dir, "connected").write_bytes(b"") == 0

            wait_for_mount(mount_process, mnt_dir, is_connected)
            for i in range(8):
                new.append(open(pjoin(mnt_dir, f"new{i}"), "wb", buffering=0))
                new[i].write(b"first ")

            Path(src_dir, "dir0", "later").touch()
            assert sorted(os.listdir(dirs[0])) == ["entry", "later"]
            while dirs:
                os.close(dirs.pop())
            for fd in files:
                for call, *args in (
                    (os.pwrite, b"wrong", 0),
                    (os.pread, 100, 0),
                    (os.ftruncate, 1),
                    (os.fsync,),
                ):
                    with pytest.raises(OSError):
                        call(fd, *args)
            while files:
                with suppress(OSError):
                    os.close(files.pop())

            for fh in new:
                fh.write(b"second")
                fh.close()
                path = Path(src_dir, os.path.basename(fh.name))
                assert path.read_bytes() == b"first second"
        finally:
            for fd in dirs + files:
                with suppress(OSError):
                    os.close(fd)
            for fh in new:
                with suppress(OSError):
                    fh.close()
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


@pytest.fixture
def fake_mount(tmp_path, monkeypatch):
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    helper = tmp_path / "fake-ssh"
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

    def mount(script=FAKE_SSH, opts=(), stdin=None):
        helper.write_text(script)
        helper.chmod(0o755)
        return _sshfs_mount("/", mnt, ["ssh_command=fake-ssh", "dir_cache=no", *opts], stdin=stdin)

    return mount


def test_readdir_reply_leak(fake_mount):
    """A failed listing must free the replies that are there (LeakSanitizer)"""
    # answers the second READDIR request first, then fails the first one
    script = FAKE_SSH.replace(
        "    else:\n",
        """    elif pkt[0] == 11:  # OPENDIR
        ids = []
        send(102, pkt[1:5] + struct.pack(">I", 1) + b"d")
    elif pkt[0] == 12:  # READDIR
        ids.append(pkt[1:5])
        if len(ids) == 2:
            name = struct.pack(">I", 1) + b"f"
            send(104, ids[1] + struct.pack(">I", 1) + name + name + bytes(4))
            send(101, ids[0] + struct.pack(">III", 4, 0, 0))
    else:
""",
    )
    with fake_mount(script) as mnt:
        with pytest.raises(PermissionError):
            os.listdir(mnt)


def test_direct_io(tmpdir, capfd):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    mount_process, mnt_dir, src_dir = _mount_sshfs(tmpdir, ["direct_io"])
    try:
        name = name_generator()
        mnt_name = pjoin(mnt_dir, name)
        src_name = pjoin(src_dir, name)
        data = b"direct io test data\n" * 100

        with open(mnt_name, "wb") as fh:
            fh.write(data)
        with open(mnt_name, "rb") as fh:
            assert fh.read() == data
        with open(src_name, "rb") as fh:
            assert fh.read() == data

        os.unlink(mnt_name)
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        umount(mount_process, mnt_dir)


@contextmanager
def _sshfs_mount(src_dir, mnt_dir, extra_opts=None, kill=False, stdin=None):
    """Mount src_dir via sshfs, yield, then unmount.

    With *kill*, sshfs is killed instead of exiting by itself.
    """
    cmdline = base_cmdline + [
        pjoin(basename, "sshfs"), "-f",
        f"localhost:{src_dir}", mnt_dir,
        "-o", "entry_timeout=0", "-o", "attr_timeout=0",
    ]
    if extra_opts:
        for opt in extra_opts:
            cmdline += ["-o", opt]
    new_env = dict(os.environ)
    new_env["G_DEBUG"] = "fatal-warnings"
    mount_process = subprocess.Popen(cmdline, env=new_env, stdin=stdin)
    try:
        wait_for_mount(mount_process, mnt_dir)
        yield mnt_dir
        with suppress(OSError):
            os.statvfs(mnt_dir)  # as in _holding_mount
    except Exception:
        cleanup(mount_process, mnt_dir)
        raise
    else:
        if kill:
            mount_process.kill()
            mount_process.wait()
            subprocess.check_call(["fusermount3", "-z", "-u", mnt_dir])
        else:
            umount(mount_process, mnt_dir)


def test_contain_symlinks(tmpdir, capfd) -> None:
    """Opt-in containment: safe symlinks resolve, dangerous ones get EPERM."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.makedirs(pjoin(src_dir, "sub"))
    with open(pjoin(src_dir, "sub", "target"), "w") as f:
        f.write("hello")

    os.symlink("sub/target", pjoin(src_dir, "safe"))
    os.symlink("./sub/target", pjoin(src_dir, "safe_dot"))
    os.symlink("/etc/passwd", pjoin(src_dir, "abs"))
    os.symlink("../../../etc/passwd", pjoin(src_dir, "dotdot"))
    os.symlink("sub/../../etc/passwd", pjoin(src_dir, "interleaved"))
    os.symlink("..", pjoin(src_dir, "bare_dotdot"))

    with _sshfs_mount(src_dir, mnt_dir, ["contain_symlinks"]):
        # Safe symlinks pass through and resolve
        assert os.readlink(pjoin(mnt_dir, "safe")) == "sub/target"
        assert os.readlink(pjoin(mnt_dir, "safe_dot")) == "./sub/target"
        with open(pjoin(mnt_dir, "safe")) as f:
            assert f.read() == "hello"

        # Dangerous: readlink returns EPERM
        for name in ("abs", "dotdot", "interleaved", "bare_dotdot"):
            with pytest.raises(OSError) as exc_info:
                os.readlink(pjoin(mnt_dir, name))
            assert exc_info.value.errno == errno.EPERM

        # Dangerous: traversal (open/stat) also EPERM
        with pytest.raises(OSError) as exc_info:
            open(pjoin(mnt_dir, "abs"))
        assert exc_info.value.errno == errno.EPERM

        with pytest.raises(OSError) as exc_info:
            os.stat(pjoin(mnt_dir, "dotdot"))
        assert exc_info.value.errno == errno.EPERM


@pytest.mark.parametrize("request_type, extra_opts", [
    (7, ["idmap=none"]),                      # LSTAT
    (17, ["follow_symlinks", "idmap=user"]),  # STAT
])
def test_mount_one_stat(fake_mount, request_type, extra_opts):
    """An ordinary directory works if the server knows only LSTAT or STAT."""
    script = FAKE_SSH.replace("pkt[0] == 7:", f"pkt[0] == {request_type}:")
    with fake_mount(script, extra_opts) as mnt:
        st = os.lstat(mnt)
        assert stat.S_ISDIR(st.st_mode)
        if "idmap=user" in extra_opts:
            assert (st.st_uid, st.st_gid) == (os.getuid(), os.getgid())
        else:
            assert (st.st_uid, st.st_gid) == (os.getuid() + 1, os.getgid() + 1)


def test_readlink_too_long(fake_mount):
    """A target that won't fit must fail instead of returning a prefix."""
    with fake_mount() as mnt:
        assert os.readlink(mnt / "short") == "a"
        try:
            target = os.readlink(mnt / "long")
        except OSError as exc:
            assert exc.errno == errno.ENAMETOOLONG
        else:
            raise AssertionError(f"readlink returned {len(target)} bytes")


def test_password_stdin(fake_mount):
    """The simulated prompt needs the complete line, including its newline."""
    prompt = """#!/usr/bin/env python3
import getpass, signal
signal.alarm(10)
if getpass.getpass() != "test":
    raise SystemExit(1)
signal.alarm(0)
"""
    with NamedTemporaryFile() as line:
        line.write(b"test\n")
        line.seek(0)
        with fake_mount(prompt + FAKE_SSH, ["password_stdin"], stdin=line) as mnt:
            assert mnt.is_dir()


def test_directport(tmp_path):
    """Speak SFTP directly over a loopback socket, without starting ssh."""
    def serve():
        conn, _ = listener.accept()
        with conn:
            subprocess.run([sys.executable, "-c", FAKE_SSH], stdin=conn, stdout=conn,
                           check=True, timeout=20)

    with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(10)
        server = pool.submit(serve)
        opts = [f"directport={listener.getsockname()[1]}", "ssh_command=false"]
        with _sshfs_mount("/", tmp_path, opts):
            assert os.readlink(tmp_path / "short") == "a"
        server.result()


@pytest.mark.parametrize("extra_opts", [[], ["follow_symlinks"]])
def test_mount_symlink(tmpdir, capfd, extra_opts) -> None:
    """The remote directory itself may be a symlink to a directory."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))
    link = str(tmpdir.join("link"))
    chain = str(tmpdir.join("chain"))
    file_link = str(tmpdir.join("file_link"))
    dangling = str(tmpdir.join("dangling"))

    with open(pjoin(src_dir, "file"), "w") as f:
        f.write("hello")
    os.symlink("..", pjoin(src_dir, "dotdot"))
    os.symlink("src", link)
    os.symlink("link", chain)
    os.symlink("src/file", file_link)
    os.symlink("nowhere", dangling)

    gid = next((g for g in os.getgroups() if g != os.getgid()), os.getgid())

    for path in (link, chain):
        os.utime(src_dir, (2000000, 2000000))
        before = [os.lstat(p) for p in (link, chain)]
        with _sshfs_mount(path, mnt_dir, extra_opts):
            assert stat.S_ISDIR(os.lstat(mnt_dir).st_mode)
            # Before the listing puts it into the cache
            if not extra_opts:
                assert stat.S_ISLNK(os.lstat(pjoin(mnt_dir, "dotdot")).st_mode)
            assert sorted(os.listdir(mnt_dir)) == ["dotdot", "file"]
            with open(pjoin(mnt_dir, "file")) as f:
                assert f.read() == "hello"

            # Only the root is followed, links below it are still links
            if not extra_opts:
                assert os.readlink(pjoin(mnt_dir, "dotdot")) == ".."

            # A change of the mount point is a change of the directory
            os.utime(mnt_dir, (1000000, 1000000))
            os.chown(mnt_dir, -1, gid)
            st = os.stat(src_dir)
            assert (st.st_mtime, st.st_gid) == (1000000, gid)
            for p, old in zip((link, chain), before):
                new = os.lstat(p)
                assert (new.st_mtime_ns, new.st_gid) == (old.st_mtime_ns, old.st_gid)

    # A symlink to anything but a directory is still refused
    for path, message in (
        (file_link, "file_link: Not a directory"),
        (dangling, "dangling: No such file or directory"),
    ):
        cmdline = base_cmdline + [
            pjoin(basename, "sshfs"), "-f", f"localhost:{path}", mnt_dir,
        ]
        for opt in extra_opts:
            cmdline += ["-o", opt]
        assert subprocess.run(cmdline, timeout=10).returncode != 0
        assert message in capfd.readouterr().err


def test_no_contain_symlinks(tmpdir, capfd) -> None:
    """Default and no_contain_symlinks: symlinks pass through and resolve."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.symlink("/etc/passwd", pjoin(src_dir, "abs_link"))
    os.symlink("../../../etc/passwd", pjoin(src_dir, "rel_escape"))

    # Naming the default must not change it
    for options in ([], ["no_contain_symlinks"]):
        with _sshfs_mount(src_dir, mnt_dir, options):
            assert os.readlink(pjoin(mnt_dir, "abs_link")) == "/etc/passwd"
            assert os.readlink(pjoin(mnt_dir, "rel_escape")) == "../../../etc/passwd"

            # Absolute symlink actually resolves (reads local /etc/passwd)
            with open(pjoin(mnt_dir, "abs_link")) as f:
                assert "root" in f.read()

            # Relative escape: kernel must traverse the link (not EPERM).
            # Target won't exist on the test host, so we just assert that
            # sshfs didn't block it - any errno other than EPERM proves
            # containment is genuinely disabled.
            with pytest.raises(OSError) as exc_info:
                os.stat(pjoin(mnt_dir, "rel_escape"))
            assert exc_info.value.errno != errno.EPERM


def test_transform_with_contain(tmpdir, capfd) -> None:
    """transform_symlinks with and without contain_symlinks."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.makedirs(pjoin(src_dir, "other"))
    with open(pjoin(src_dir, "other", "file"), "w") as f:
        f.write("data")
    # Absolute in-base: transform rewrites to "other/file" (no ..)
    os.symlink(pjoin(src_dir, "other", "file"), pjoin(src_dir, "inbase"))
    # Absolute in-base but sibling: transform rewrites to "../other/file"
    os.makedirs(pjoin(src_dir, "sub"))
    os.symlink(pjoin(src_dir, "other", "file"), pjoin(src_dir, "sub", "sibling"))
    # Absolute and outside: transform leaves it alone
    os.symlink("/etc/passwd", pjoin(src_dir, "sub", "outside"))
    # Starts inside, but leads out again
    os.symlink(pjoin(src_dir, "other", "..", "..", "secret"),
               pjoin(src_dir, "sub", "escape"))

    with _sshfs_mount(src_dir, mnt_dir,
                      ["transform_symlinks", "contain_symlinks"]):
        # Direct child: transform produces "other/file" - no .., passes
        link = os.readlink(pjoin(mnt_dir, "inbase"))
        assert ".." not in link.split("/")
        with open(pjoin(mnt_dir, "inbase")) as f:
            assert f.read() == "data"

        # Sibling: transform produces "../other/file", which stays inside
        assert os.readlink(pjoin(mnt_dir, "sub", "sibling")) == "../other/file"
        with open(pjoin(mnt_dir, "sub", "sibling")) as f:
            assert f.read() == "data"

        for name in ("outside", "escape"):
            with pytest.raises(OSError) as exc_info:
                os.readlink(pjoin(mnt_dir, "sub", name))
            assert exc_info.value.errno == errno.EPERM

    # Naming the default must not change it
    for options in ([], ["no_contain_symlinks"]):
        with _sshfs_mount(src_dir, mnt_dir, ["transform_symlinks", *options]):
            assert os.readlink(pjoin(mnt_dir, "sub", "sibling")) == "../other/file"
            assert os.readlink(pjoin(mnt_dir, "sub", "outside")) == "/etc/passwd"


def test_contain_symlinks_dotdot(tmpdir, capfd) -> None:
    """A leading .. is allowed up to the mount root, any other .. is not."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.makedirs(pjoin(src_dir, "foo"))
    os.makedirs(pjoin(src_dir, "sub", "deep"))
    with open(pjoin(src_dir, "foo", "file"), "w") as f:
        f.write("hello")
    # Next to the mount point, where an escaping link would end up
    with open(str(tmpdir.join("secret")), "w") as f:
        f.write("secret")

    inside = {
        "sub/up": "../foo/file",
        "sub/slashes": "..//foo/file",
        "sub/deep/up2": "../../foo/file",
        "sub/deep/dots": "./.././../foo/file",
    }
    blocked = {
        "out": "../secret",
        "sub/out": "../../secret",
        "sub/deep/out": "../../../secret",
        "sub/deep/out_dir": "../../..",
        # The server can point any component elsewhere, here back to the root
        "chain": "self/../secret",
        "chain2": "self/self/self/../../../secret",
        "sub/chain": "../self/../secret",
        "sub/up_twice": "root/../secret",
        # Stays inside, but only if "sub" is a real directory
        "sub/back": "../sub/../foo/file",
    }
    os.symlink(".", pjoin(src_dir, "self"))
    os.symlink("..", pjoin(src_dir, "sub", "root"))
    for name, target in {**inside, **blocked}.items():
        os.symlink(target, pjoin(src_dir, name))

    with _sshfs_mount(src_dir, mnt_dir, ["contain_symlinks"]):
        for name, target in inside.items():
            assert os.readlink(pjoin(mnt_dir, name)) == target
            with open(pjoin(mnt_dir, name)) as f:
                assert f.read() == "hello"
        assert "foo" in os.listdir(pjoin(mnt_dir, "sub", "root"))

        for name in blocked:
            for func in (os.readlink, os.stat, open):
                with pytest.raises(OSError) as exc_info:
                    func(pjoin(mnt_dir, name))
                assert exc_info.value.errno == errno.EPERM, name

    # Naming the default must not change it
    for options in ([], ["no_contain_symlinks"]):
        with _sshfs_mount(src_dir, mnt_dir, options):
            for name, target in {**inside, **blocked}.items():
                assert os.readlink(pjoin(mnt_dir, name)) == target


def test_contain_symlinks_report(tmpdir, capfd) -> None:
    """The first blocked symlink is reported, with its name escaped."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.symlink("/etc/passwd", pjoin(src_dir, "new\nline"))
    os.symlink("file", pjoin(src_dir, "safe"))

    with _sshfs_mount(src_dir, mnt_dir, ["contain_symlinks"]):
        assert os.readlink(pjoin(mnt_dir, "safe")) == "file"
        for _ in range(2):
            with pytest.raises(OSError) as exc_info:
                os.readlink(pjoin(mnt_dir, "new\nline"))
            assert exc_info.value.errno == errno.EPERM

    err = capfd.readouterr().err
    assert err.count("blocked symlink") == 1
    assert f"blocked symlink {os.path.realpath(mnt_dir)}/new\\nline, " in err
    assert "-o contain_symlinks" in err
    assert "-o no_contain_symlinks" in err


def test_contain_symlinks_rename(tmpdir, capfd) -> None:
    """A symlink is checked again after its directory moved up."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.makedirs(pjoin(src_dir, "a", "b"))
    with open(pjoin(src_dir, "file"), "w") as f:
        f.write("hello")
    os.symlink("../../file", pjoin(src_dir, "a", "b", "link"))

    with _sshfs_mount(src_dir, mnt_dir, ["contain_symlinks"]):
        with open(pjoin(mnt_dir, "a", "b", "link")) as f:
            assert f.read() == "hello"

        os.rename(pjoin(mnt_dir, "a", "b"), pjoin(mnt_dir, "b"))
        for func in (os.readlink, open):
            with pytest.raises(OSError) as exc_info:
                func(pjoin(mnt_dir, "b", "link"))
            assert exc_info.value.errno == errno.EPERM


def test_contain_symlinks_subdir_module(tmpdir, capfd) -> None:
    """With the subdir module sshfs sees longer paths than the mount has."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.makedirs(pjoin(src_dir, "sub"))
    with open(pjoin(src_dir, "sub", "file"), "w") as f:
        f.write("hello")
    os.symlink("file", pjoin(src_dir, "sub", "safe"))
    os.symlink("../secret", pjoin(src_dir, "sub", "out"))

    # Skip the normal exit: with a module loaded, libfuse leaks memory and
    # 3.10 can crash in fuse_fs_destroy()
    with _sshfs_mount(src_dir, mnt_dir,
                      ["contain_symlinks", "modules=subdir,subdir=/sub"],
                      kill=True):
        with open(pjoin(mnt_dir, "safe")) as f:
            assert f.read() == "hello"
        with pytest.raises(OSError) as exc_info:
            os.readlink(pjoin(mnt_dir, "out"))
        assert exc_info.value.errno == errno.EPERM


def test_contain_symlinks_option_precedence(tmpdir, capfd) -> None:
    """Last option wins when contain_symlinks and no_contain_symlinks both set."""

    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    _check_ssh_localhost()

    mnt_dir = str(tmpdir.mkdir("mnt"))
    src_dir = str(tmpdir.mkdir("src"))

    os.symlink("/etc/passwd", pjoin(src_dir, "abs"))

    # no_contain_symlinks last: containment disabled, readlink succeeds
    with _sshfs_mount(src_dir, mnt_dir,
                      ["contain_symlinks", "no_contain_symlinks"]):
        assert os.readlink(pjoin(mnt_dir, "abs")) == "/etc/passwd"

    # contain_symlinks last: containment enabled, EPERM
    with _sshfs_mount(src_dir, mnt_dir,
                      ["no_contain_symlinks", "contain_symlinks"]):
        with pytest.raises(OSError) as exc_info:
            os.readlink(pjoin(mnt_dir, "abs"))
        assert exc_info.value.errno == errno.EPERM
