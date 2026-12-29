# Security policy

## Reporting a vulnerability

Please report security problems
[privately on GitHub](https://github.com/libfuse/sshfs/security/advisories/new),
not in a public issue, pull request or mailing list post.

Include the SSHFS version (`sshfs -V`), your operating system, the steps to
reproduce the problem, and its impact. If the `sshfs` command matters, include it
without passwords or other private details.

If we confirm a vulnerability, we will work on a fix with you in private, publish
it in a new release with an advisory, and offer you credit.

## Scope

Attacks on the client by a malicious server are in scope, and so is unsafe
handling of an untrusted mount source (`[user@]host:[dir]`) or mountpoint.

Options that turn off a protection or run a command you choose are not, such as
`directport` and `ssh_command`. `-o contain_symlinks` is off by default, unlike
in SSHFS 3.7.6 and 3.7.7. Symbolic links that point out of the mount are only
in scope when it is on; without it they are passed on unchanged, as with NFS.
Please report problems in OpenSSH, libfuse or macFUSE to those projects.

## Supported versions

Security fixes are published in a new release and are not backported to older
ones. Distributions often add them to older versions, so check your
distribution's security tracker if you use its package.
