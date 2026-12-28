#!/bin/sh
#
# Don't call this script. It is used internally by the Meson
# build system. Thank you for your cooperation.
#

set -e
unset CDPATH  # cd would print the directory

bindir="$2"
sbindir="$1"
prefix="${MESON_INSTALL_DESTDIR_PREFIX}"

mkdir -p -- "${prefix}/${sbindir}" "${prefix}/${bindir}"

# Compute the path to $2/sshfs from $1 without GNU ln --relative.
# Use physical directories in case either path crosses a symlink.
relative() {
    from=$(cd -P -- "$1" && pwd -P) || return 1
    to=$(cd -P -- "$2" && pwd -P) || return 1
    to="${to%/}/sshfs"
    common="${from%/}" up=""
    while [ "${to#"$common"/}" = "$to" ]; do
        common="${common%/*}"
        up="../$up"
    done
    printf '%s%s\n' "$up" "${to#"$common"/}"
}

target=$(relative "${prefix}/${sbindir}" "${prefix}/${bindir}")
ln -svf -- "${target}" "${prefix}/${sbindir}/mount.sshfs"
ln -svf -- "${target}" "${prefix}/${sbindir}/mount.fuse.sshfs"
