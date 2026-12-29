"""Run each workload locally and through SSHFS, then check the server too."""
import ctypes
import os
import shlex
import sys
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack
from pathlib import Path
from subprocess import PIPE, check_call, check_output, run

import pytest

from test_sshfs import (
    HOLDING_SERVER, Hold, _find_sftp_server, _holding_mount, _mount_sshfs,
    _sshfs_mount, _start_held_listing,
)
from util import FUSERMOUNT, base_cmdline, basename, cleanup, fuse_test_marker

pytestmark = fuse_test_marker()

# A child closes a copy of the temporary file after sed writes to it.
SAVE = "sed -uni 's/hello/saved/p; e true' seed"

# Each step starts from the preceding one's result. Compare only explicit times.
STEPS = {
    "read": f"cat seed; {SAVE}; cat seed; ls -1; mkdir tree tree/bin; seq 40000 >tree/app",
    "names": """mkdir pages; touch pages/{1..201}; ls -1 pages; rm -r pages
        rmdir tree 2>&1 || echo $?; mkdir tree 2>&1 || echo $?; cat missing 2>&1 || echo $?
        cp seed 'spaced name'; chmod 000 seed; cat seed 2>&1 || echo $?; chmod 600 seed""",
    "edit": """echo end >>tree/app; printf abc | dd of=tree/app bs=1 seek=4093 conv=notrunc status=none
        sort -o tree/app tree/app; cp seed zero; truncate -s 0 zero; stat -c %s zero; rm zero
        truncate -s 262144 tree/app; cksum tree/app; truncate -s 150000 tree/app
        sed -i s/7/8/g tree/app; chmod 1750 tree/bin; chmod 751 tree/app; touch -d @1000000 tree/app""",
    "links": """ln tree/app tree/copy; ln -s ../app tree/bin/run; ln -s missing dangling
        mkdir dangling 2>&1 || echo $?; cksum tree/bin/run; readlink dangling; stat -c %Y tree/app""",
    "sparse": """printf x | dd of=image bs=1 seek=4294967296 conv=notrunc status=none
        stat -c %s image; tail -c 1 image; rm image""",
    "publish": """exec 3>stage; echo first >&3; mv stage current; echo last >&3; exec 3>&-
        exec 4<tree/app; mv tree old; exec 4<&-; mkdir tree; test ! -e tree/app; rmdir tree; mv old tree
        cp seed next; mv -n next current 2>&1 || echo $?; cat current next; mv next current; cat current""",
    "parallel": """for n in {1..4}; do (seq 10000 >part$n) & pids[$n]=$!; done
        ls -l >/dev/null; for pid in "${pids[@]}"; do wait "$pid"; done; cksum part*""",
    "tar": """tar --sort=name -cf save.tar tree; mv save.tar other/save.tar
        mkdir restore; tar --no-same-owner -xpf other/save.tar -C restore
        rm other/save.tar; stat -c '%a %Y' restore/tree/app; cmp seed current""",
    "rsync": """rm tree/copy; mkdir tree/copy; echo changed >>tree/app; chmod 700 tree/app
        touch restore/tree/old; rsync -rlpc --delete --fsync --no-whole-file tree restore/
        rsync -rlpcni --delete tree restore/; test ! -e restore/tree/old""",
    "git": """git init -q --template=; git add -f tree; git write-tree;
        rm -r tree; git restore tree; rm -rf .git""",
}


def _server_changes(src, mnt, hold, pool):
    # Keep the name warm. The server appends while its old listing is in flight.
    seed = mnt / "seed"
    seed.write_bytes(b"hel")
    gate, listing = _start_held_listing(mnt, hold)
    try:
        with (src / "seed").open("ab") as log:
            log.write(b"lo\n")
        size = seed.stat().st_size
    finally:
        gate.release()
    assert "seed" in listing.result(timeout=30)
    assert seed.stat().st_size == size == (src / "seed").stat().st_size

    # Another client creates the log between our lookup and exclusive open.
    log = mnt / "log"
    create = Hold(hold, "request3")
    exclusive = pool.submit(log.touch, exist_ok=False)
    try:
        create.wait()
        (src / "log").write_bytes(b"1")
    finally:
        create.release()
    with pytest.raises((PermissionError, FileExistsError)):
        exclusive.result(timeout=15)

    # Open for append instead. Neither writer may lose data, even if fsync fails.
    with log.open("ab", buffering=0) as f:
        with (src / "log").open("ab") as other:
            other.write(b"2")
        f.write(b"3")
        fail = hold.join("request200.fail").ensure()
        with pytest.raises(PermissionError):
            os.fsync(f.fileno())
        fail.remove()
    assert (src / "log").read_bytes() == b"123"

    # Truncating the last byte by name must follow all the queued writes.
    f = log.open("ab", buffering=0)
    writes = Hold(hold, "request6")
    try:
        for i in range(40):
            assert f.write(bytes([i])) == 1
        writes.wait()
        shrink = pool.submit(os.truncate, log, 3 + 39)
        assert not wait([shrink], timeout=0.3).done
    finally:
        writes.release()
        pool.submit(f.close).result(timeout=15)
    shrink.result()
    assert (src / "log").read_bytes() == b"123" + bytes(range(39))
    log.unlink()

    # A generic SFTP failure must not turn into a name collision.
    new = mnt / "new"
    for op, action in [(3, new.touch), (3, lambda: os.mknod(new)),
                       (9, lambda: seed.chmod(0o777)), (13, seed.unlink),
                       (14, new.mkdir), (20, lambda: new.symlink_to("seed")), (200, lambda: os.link(seed, new))]:
        fail = hold.join(f"request{op}.fail").ensure()
        with pytest.raises(PermissionError):
            action()
        fail.remove()

    # Refuse WRITE. The original must survive for the retry in the first step.
    fail = hold.join("request6.fail").ensure()
    save = run(["bash", "-c", SAVE], cwd=mnt, stderr=PIPE, timeout=30)
    fail.remove()
    assert save.returncode == 4, save
    assert (src / "seed").read_bytes() == b"hello\n"


def _daemon(tmp_path, mnt, mounts, delayed):
    # For delay_connect, the server is unavailable until daemonization finishes.
    ssh = tmp_path / "sshfs-test-ssh"
    ssh.write_text(f"""#!/bin/sh -e
cd "${{0%/*}}"
printf '%s\\n' "$@" >args
cd src
exec {shlex.quote(_find_sftp_server())}
""")
    if delayed:
        opts = ["-s", "-o", "direct_io,delay_connect,no_check_root,max_read=131072,max_write=131072"]
    else:
        opts = []
        ssh.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", G_DEBUG="fatal-warnings")
    check_call([*base_cmdline, Path(basename) / "sshfs", *opts, "-C", "-p", "2222", "-F", "config",
                "-o", "BatchMode=yes,ssh_command=sshfs-test-ssh", "host:", mnt], env=env, timeout=30)
    mounts.callback(check_call, [FUSERMOUNT, "-zu", mnt])
    if delayed:
        ssh.chmod(0o755)
    assert (mnt / "seed").is_file()
    assert {"-oPort=2222", "-oCompression=yes", "-Fconfig", "-oBatchMode=yes",
            "host"} <= set((tmp_path / "args").read_text().splitlines())


@pytest.mark.parametrize("profile", [
    "daemon", "entry_timeout=1,attr_timeout=1,dcache_max_size=4,dcache_clean_interval=1,dcache_min_clean_interval=0",
    "dir_cache=no,sync_readdir", "max_conns=3", "direct-delayed",
    "sshfs_sync,workaround=buflimit", "idmap=user,contain_symlinks", "workaround=truncate",
    "no-lsetstat", "limited-server", "workaround=renamexdev", "short-reads",
])
def test_workloads(tmp_path, tmpdir, capfd, profile):
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    src, mnt, local = (tmp_path / n for n in ("src", "mnt", "local"))
    with ExitStack() as mounts:
        # The server applies its own umask to new files, usually 022 or 002.
        mounts.callback(os.umask, os.umask(0o022))
        if profile == "short-reads":
            mount, backing, hold = mounts.enter_context(_holding_mount(tmpdir, capfd, ["entry_timeout=60"]))
            mnt, src = Path(mount), Path(backing)
            hold.join("read_faults").write(f"5000 {1 << 40}")
        else:
            src.mkdir()
            mnt.mkdir()
        for root in (src, local):
            (root / "other").mkdir(parents=True)
            (root / "seed").write_bytes(b"hello\n")
        if profile in ("daemon", "direct-delayed"):
            _daemon(tmp_path, mnt, mounts, profile == "direct-delayed")
        elif profile == "short-reads":
            pool = ThreadPoolExecutor(1)
            mounts.callback(pool.shutdown, wait=False)
            _server_changes(src, mnt, hold, pool)
        else:
            if profile == "workaround=renamexdev":
                second = tmp_path / "second"
                second.symlink_to("remote")
                (tmp_path / "remote").mkdir()
                mounts.enter_context(_sshfs_mount(second, src / "other"))
            elif profile in ("limited-server", "no-lsetstat"):
                deny = "lsetstat" if profile == "no-lsetstat" else r"stat\,posix-rename\,fsync\,statvfs\,fstatvfs"
                profile = rf"workaround=rename:fstat,sftp_server={shlex.quote(_find_sftp_server())} -P {deny}"
            mounts.enter_context(_sshfs_mount(src, mnt, [profile]))

        if "dir_cache=no" in profile:
            assert "seed" in os.listdir(mnt)
            moved = (src / "seed").rename(src / "changed")
            assert "changed" in os.listdir(mnt)
            moved.rename(src / "seed")

        sv = os.statvfs(mnt)
        assert sv.f_bfree >= sv.f_bavail

        # Keep Git local to the test even when invoked by a Git hook.
        env = dict(PATH=os.environ["PATH"], LC_ALL="C", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        libc = ctypes.CDLL(None)
        for name, step in STEPS.items():
            cmd = ["bash", "-euo", "pipefail", "-c", step]
            expected = check_output(cmd, cwd=local, env=env, timeout=60)
            assert check_output(cmd, cwd=mnt, env=env, timeout=60) == expected, name
            if name == "links":
                assert (src / "tree/app").samefile(src / "tree/copy")
                # Rust touch sets both times. Ask for UTIME_NOW and UTIME_OMIT directly.
                now, omit = (1 << 30) - 1, (1 << 30) - 2
                for path, ts in (("tree/bin/run", (0, now, 0, omit)), ("tree/bin/run", (0, omit, 0, now)),
                                 ("tree/app", (0, now, 0, omit))):
                    assert libc.utimensat(-100, os.fsencode(mnt / path), (ctypes.c_long * 4)(*ts), 0x100) == 0
                    assert (src / "tree/app").stat().st_mtime == (mnt / "tree/app").stat().st_mtime == 1000000
            elif name == "tar":
                assert (src / "restore/tree/app").stat().st_mtime == 1000000
            for root in (src, mnt):
                diff = check_output(["rsync", "-rlpcni", "--delete", f"{local}/", root])
                assert not diff, (name, root, diff)


def test_disconnect(tmpdir, capfd):
    """Without reconnect, losing the server should end the mount."""
    capfd.register_output(r"^Warning: Permanently added 'localhost' .+", count=0)
    server = tmpdir.join("server")
    server.write(HOLDING_SERVER.format(python=sys.executable, server=_find_sftp_server(), hold_dir=str(tmpdir)))
    server.chmod(0o755)
    proc, mnt, src = _mount_sshfs(tmpdir, [f"sftp_server={shlex.quote(str(server))}"])
    try:
        Path(src, "file").write_bytes(b"data")
        tmpdir.join("request7.drop").ensure()  # Drop LSTAT before opening a handle.
        with pytest.raises(OSError):
            Path(mnt, "file").stat()
        assert proc.wait(timeout=15) in (0, 1)
        assert not os.path.ismount(mnt)
    finally:
        cleanup(proc, mnt)
