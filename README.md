# SSHFS

[![build and test](https://github.com/libfuse/sshfs/actions/workflows/build-ubuntu.yml/badge.svg?branch=master)](https://github.com/libfuse/sshfs/actions/workflows/build-ubuntu.yml?query=branch%3Amaster)
[![macos build](https://github.com/libfuse/sshfs/actions/workflows/build-macos.yml/badge.svg?branch=master)](https://github.com/libfuse/sshfs/actions/workflows/build-macos.yml?query=branch%3Amaster)
[![Latest release](https://img.shields.io/github/v/release/libfuse/sshfs)](https://github.com/libfuse/sshfs/releases/latest)
[![In repositories](https://repology.org/badge/tiny-repos/fusefs:sshfs.svg)](https://repology.org/project/fusefs:sshfs/versions)

SSHFS mounts a remote directory over SSH, so you can work with the files as if
they were local. It uses SFTP, which most SSH servers enable by default, so
there is usually nothing to set up on the server.

```
mkdir -p ~/mnt
sshfs user@host:/remote/dir ~/mnt
```

Symbolic links from the server are followed on your computer and can point at
your local files. If you don't trust the server and everyone who can change its
files, add `-o contain_symlinks` (in `/etc/fstab`, add `contain_symlinks` to the
options). It is off by default, but SSHFS 3.7.6 and 3.7.7 had it on.

SSHFS is maintained and has been in production use for many years.

## Installation

| System | Command |
| --- | --- |
| Debian, Ubuntu | `apt install sshfs` |
| Fedora, RHEL (with EPEL) | `dnf install fuse-sshfs` |
| Arch Linux | `pacman -S sshfs` |
| Alpine | `apk add sshfs` |
| openSUSE | `zypper install sshfs` |
| FreeBSD | `pkg install fusefs-sshfs` |
| macOS | `brew install --cask sshfs-mac` |

Run these as root or with `sudo`, except `brew`.

Packages can be older than the latest release, but some distributions add
security fixes to older versions. Run `sshfs -V` to see your version, and see
[Packaging status](#packaging-status) for other systems.

On macOS, SSHFS needs [macFUSE](https://macfuse.github.io/), which Homebrew
installs along with it. If you use the `.pkg` from the
[releases page](https://github.com/libfuse/sshfs/releases) instead, install
macFUSE first.

For Windows, see [SSHFS-Win](https://github.com/winfsp/sshfs-win), a separate
project. To compile SSHFS yourself, see
[Building from source](#building-from-source).

## Usage

To mount a remote directory:

```
sshfs [user@]host:[directory] mountpoint [options]
```

Run SSHFS as a regular user, not as root. The mountpoint must be an existing
directory that you own. Without a directory, your remote home directory is
mounted. Put numeric IPv6 addresses in square brackets and quote them, as in
`'[2001:db8::1]:'`.

SSHFS runs `ssh` to connect, so your keys, `~/.ssh/config` and host aliases work
as usual, and `ssh` asks for a password if it needs one. Without a user name,
`ssh` uses the one from your configuration, or else your local one.

To unmount:

```
fusermount3 -u mountpoint    # Linux
umount mountpoint            # macOS, BSD
```

### Common options

| Option | Effect |
| --- | --- |
| `-p PORT` | Connect to a different port |
| `-o IdentityFile=FILE` | Try this SSH key |
| `-o reconnect,ServerAliveInterval=15` | Notice a dropped connection and reconnect |
| `-o ro` | Mount read-only |
| `-o idmap=user` | Show the remote user's files as owned by you (default on macOS) |

By default, only you can access the mount. `-o allow_other,default_permissions`
lets other local users in and checks file permissions, but the server still sees
every request as yours. On Linux, this needs `user_allow_other` in
`/etc/fuse.conf`.

Many `ssh_config(5)` options also work with `-o`. The manual page (`man sshfs`
or [sshfs.rst](sshfs.rst)) describes all options, mounting from `/etc/fstab`,
and [how to restrict a program that uses a mount](sshfs.rst#restricting-a-program-that-uses-a-mount).

### Common problems

**The mount hangs after a network problem or a long idle time.** Restore the
connection if you can. Otherwise, stop the `sshfs` process of that mount to
release programs that are stuck. This loses data that was still being written.
Unmount the old mount if it is still there.

Next time, mount with `-o reconnect,ServerAliveInterval=15`. Reconnecting needs a
login without a password prompt, such as a key. Files that were open have to be
opened again, and data that was being written can be lost.

**Symbolic links fail with "Operation not permitted".** SSHFS 3.7.6 and 3.7.7,
and some patched older packages, block absolute links and links that contain
`..`. Newer versions only block links with `-o contain_symlinks`, described
[above](#sshfs). If you trust the server and everyone who can create links
there, `-o no_contain_symlinks` allows all links.

**The mount fails and the reason is unclear.** Check that `sftp user@host`
works. Then run the same `sshfs` command with `-d`, which keeps it in the
foreground and prints debugging output. `-o LogLevel=DEBUG` adds details from
`ssh`.

## Getting help

Ask questions on the
[fuse-sshfs mailing list](https://lists.sourceforge.net/lists/listinfo/fuse-sshfs)
(<fuse-sshfs@lists.sourceforge.net>).

Report bugs on the [issue tracker](https://github.com/libfuse/sshfs/issues).
Include your operating system, the output of `sshfs -V`, the full `sshfs`
command, and its output with `-d` added. Remove private host names, user names
and paths first. Pull requests are welcome.

Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Building from source

These steps are for Linux. You need:

* a C compiler and `pkg-config`
* [libfuse](https://github.com/libfuse/libfuse) 3.1.0 or newer and
  [GLib](https://docs.gtk.org/glib/), with development headers
* [Meson](https://mesonbuild.com/) 0.42 or newer and
  [Ninja](https://ninja-build.org/)
* `rst2man` from Docutils, for the manual page (optional)

On Debian and Ubuntu:

```
sudo apt install gcc pkg-config fuse3 libfuse3-dev libglib2.0-dev meson ninja-build python3-docutils
```

Download and extract the `.tar.xz` file from the
[latest release](https://github.com/libfuse/sshfs/releases/latest), then run in
its directory:

```
meson setup build
ninja -C build
(cd build && python3 -m pytest test/)    # optional
sudo ninja -C build install
```

The tests need [pytest](https://docs.pytest.org/) (`python3-pytest` on Debian and
Ubuntu) and an SSH server on your machine that lets you run `ssh localhost`
without a password. Tests that need FUSE are skipped if it is not available.

## Bypassing SSH

SSHFS can also talk to `sftp-server` directly, for example to share folders with
a virtual machine without the cost of encryption.

**There is no encryption and no login.** Anyone who can connect gets the file
access of the user running `sftp-server`, also outside `/remote/dir`. That can
include other local users and, with vsock, other virtual machines on the host.
Only use this if you trust all of them.

These examples need `socat`. The path of `sftp-server` is the one from Debian
and Ubuntu; on Fedora it is `/usr/libexec/openssh/sftp-server`. IPv6 and vsock
need SSHFS 3.7.5 or newer.

### Over TCP

```
# on the server; only accepts connections from the same machine
socat tcp-listen:1234,bind=127.0.0.1,reuseaddr,fork exec:/usr/lib/openssh/sftp-server
# on the client
sshfs -o directport=1234 127.0.0.1:/remote/dir ~/mnt
```

With IPv6:

```
socat 'tcp6-listen:1234,bind=[::1],reuseaddr,fork' exec:/usr/lib/openssh/sftp-server
sshfs -o directport=1234 '[::1]:/remote/dir' ~/mnt
```

### Over vsock

On Linux, [vsock](https://man7.org/linux/man-pages/man7/vsock.7.html) connects a
virtual machine and its host without a network. To mount a directory from the
host inside the virtual machine:

```
# on the host
socat VSOCK-LISTEN:12345,fork EXEC:/usr/lib/openssh/sftp-server
# in the virtual machine (the host always has CID 2)
sshfs -o vsock=2:12345 unused_host:/remote/dir ~/mnt
```

## Packaging status

Red means that Repology considers the version outdated. It may still have the
latest security fixes.

[![Packaged versions](https://repology.org/badge/vertical-allrepos/fusefs:sshfs.svg?columns=4&exclude_unsupported=1&header=)](https://repology.org/project/fusefs:sshfs/versions)
