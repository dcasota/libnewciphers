# shellcheck shell=bash
# shellcheck disable=SC2034 # the variables are read by ci/build-deps.sh, which sources this file
# Pinned upstreams of tools/tpm-seal (sourced by ci/build-deps.sh; registered in
# .claude/skills/upstream-drift-review/reference/upstreams.yml, which cites this file).
#
# Each archive is accepted only if BOTH hold: its SHA-256 is the one below (tools/ci/fetch.sh),
# and its detached OpenPGP signature verifies with the key in ci/keys/ whose fingerprint is
# given below (gpgv, with only that key in the keyring).
#
# Verified on 2026-12-30 (README.md, "Pinned upstreams"): the release tag names the commit
# below (GitHub API; the tag objects are signed and GitHub reports them as verified); the
# signature of each archive verifies with the key; the key was taken from the GitHub account
# of the person who published the release (https://github.com/<login>.gpg) and is also
# published on keys.openpgp.org under the same fingerprint.

# tpm2-tss 4.2.3, https://github.com/tpm2-software/tpm2-tss, tag 4.2.3 (2026-11-27),
# commit b2d9cc978cd12e6b3782025273e98df8206af278. Release archive made by the project
# (tpm2-tss-4.2.3.tar.gz) and its signature tpm2-tss-4.2.3.tar.gz.asc, signed by
# Juergen Repp (GitHub JuergenReppSIT, the release author).
TSS_VERSION=4.2.3
TSS_URL="https://github.com/tpm2-software/tpm2-tss/releases/download/4.2.3/tpm2-tss-4.2.3.tar.gz"
TSS_SHA256=8c383fca3ccc1c37c4103ecc7b10e8bfad5663bd4968237d02e9fd8367c8dae5
TSS_SIG_URL="https://github.com/tpm2-software/tpm2-tss/releases/download/4.2.3/tpm2-tss-4.2.3.tar.gz.asc"
TSS_SIG_SHA256=2c6f84e3ca73bf9adbfaa3985ef720f2eb6ff705c3335b9c8cdb81999c09abd2
TSS_KEY_FPR=7A8F470DA9C8B2CACED1DBAAF1B152D9441A2563

# libtpms v0.10.3, https://github.com/stefanberger/libtpms, tag v0.10.3 (2026-12-01),
# commit e09759c53e2184f5a4865f21aa03ef7036e29bbb. The project signs GitHub's archive of the
# tag (release asset v0.10.3.tar.gz.asc over archive/refs/tags/v0.10.3.tar.gz), signed by
# Stefan Berger (GitHub stefanberger, the maintainer).
LIBTPMS_VERSION=0.10.3
LIBTPMS_URL="https://github.com/stefanberger/libtpms/archive/refs/tags/v0.10.3.tar.gz"
LIBTPMS_SHA256=624b1bb12f0c491c1bcad7ea5255997a3b2620a05daae3d6ad0f803891cb4723
LIBTPMS_SIG_URL="https://github.com/stefanberger/libtpms/releases/download/v0.10.3/v0.10.3.tar.gz.asc"
LIBTPMS_SIG_SHA256=cbd2649b22f15b60e3de2538de56a50a8a32339df3f80c80968ab9d1e5378579
LIBTPMS_KEY_FPR=B818B9CADF9089C2D5CEC66B75AD65802A0B4211

# swtpm v0.10.2, https://github.com/stefanberger/swtpm, tag v0.10.2 (2026-08-19),
# commit 32b5a0575991a73398de9749d63cafd847008af2. Archive and signature as for libtpms.
SWTPM_VERSION=0.10.2
SWTPM_URL="https://github.com/stefanberger/swtpm/archive/refs/tags/v0.10.2.tar.gz"
SWTPM_SHA256=f61cf6f1e9bbcb4cefb30b70cafaf1c4df54c6961e65cfa63830e8ad0e220134
SWTPM_SIG_URL="https://github.com/stefanberger/swtpm/releases/download/v0.10.2/v0.10.2.tar.gz.asc"
SWTPM_SIG_SHA256=aee1ed0101213d7af84a65e7217939c656bd0df230cea8f36e61e802f40d98c6
SWTPM_KEY_FPR=B818B9CADF9089C2D5CEC66B75AD65802A0B4211
