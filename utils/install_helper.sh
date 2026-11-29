#!/bin/sh
#
# Don't call this script. It is used internally by the Meson
# build system. Thank you for your cooperation.
#

set -e

bindir="$2"
sbindir="$1"
prefix="${MESON_INSTALL_DESTDIR_PREFIX}"

mkdir -p "${prefix}/${sbindir}" "${prefix}/${bindir}"

# Path of file $2 relative to directory $1, from their physical locations as
# GNU ln --relative uses, but in plain sh: BusyBox and BSD ln have no
# --relative. Both directories exist, so cd -P resolves ".", ".." and links.
relative() {
    from=$(cd -P -- "$1" && pwd -P)
    to="$(cd -P -- "$(dirname -- "$2")" && pwd -P)/$(basename -- "$2")"
    common="$from" up=""
    while [ "${to#"$common"/}" = "$to" ]; do
        common="${common%/*}"
        up="../$up"
    done
    printf '%s%s\n' "$up" "${to#"$common"/}"
}

target=$(relative "${prefix}/${sbindir}" "${prefix}/${bindir}/sshfs")

ln -svf "${target}" "${prefix}/${sbindir}/mount.sshfs"
ln -svf "${target}" "${prefix}/${sbindir}/mount.fuse.sshfs"
