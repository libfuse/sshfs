#!/bin/sh
#
# Don't call this script. It is used internally by the Meson
# build system. Thank you for your cooperation.
#

set -e

bindir="$2"
sbindir="$1"
prefix="${MESON_INSTALL_DESTDIR_PREFIX}"

# Path of $2 relative to directory $1, both absolute. Plain sh, so it
# also works where ln has no --relative (BusyBox, BSD).
relative() {
    from=$(printf '%s\n' "$1" | sed 's|//*|/|g; s|/$||')
    to=$(printf '%s\n' "$2" | sed 's|//*|/|g')
    common="$from" up=""
    while [ "${to#"$common"/}" = "$to" ]; do
        common="${common%/*}"
        up="../$up"
    done
    printf '%s%s\n' "$up" "${to#"$common"/}"
}

mkdir -p "${prefix}/${sbindir}"

target=$(relative "${prefix}/${sbindir}" "${prefix}/${bindir}/sshfs")

ln -svf "${target}" "${prefix}/${sbindir}/mount.sshfs"
ln -svf "${target}" "${prefix}/${sbindir}/mount.fuse.sshfs"
