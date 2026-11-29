# Linux packages

CI builds atlantis on every push to `main` and publishes package repositories
as the assets of GitHub releases. Your package manager reads a release like
any other repository, and `apt upgrade`, `dnf upgrade` or `pacman -Syu`
pick up each push.

| Distribution | Repository | Built by |
|---|---|---|
| Arch Linux | release `arch-x86_64` | `arch/`, `.github/workflows/arch.yml` |
| Debian 12+, Ubuntu 22.04+ | release `deb` | `deb/build.sh`, `.github/workflows/linux.yml` |
| Fedora, and other rpm distributions | releases `repodata` and `rpm-x86_64` | `rpm/build.sh`, `.github/workflows/linux.yml` |

atlantis needs only the C library. So one binary, built on Debian 12, goes
into both the `.deb` and the `.rpm`, and runs on any distribution with glibc
2.34 or later. The packages are signed with the key `undefinedopcode
packages`, fingerprint `5C92C7FD64DAB8EFD20667A0F456F750ECB36FB4`, as
PuddleJumper's are.

While this repository is private, its release assets download only for
people who can see it, so these repositories work for everyone only once it
is public.

## Debian and Ubuntu

```sh
sudo curl -fsSLo /etc/apt/keyrings/undefinedopcode.asc \
  https://github.com/undefinedopcode/atlantis/releases/download/deb/atlantis.asc
gpg --show-keys /etc/apt/keyrings/undefinedopcode.asc   # check the fingerprint
echo 'deb [signed-by=/etc/apt/keyrings/undefinedopcode.asc] https://github.com/undefinedopcode/atlantis/releases/download/deb ./' \
  | sudo tee /etc/apt/sources.list.d/atlantis.list
sudo apt update && sudo apt install atlantis
```

## Fedora

```sh
sudo dnf config-manager addrepo \
  --from-repofile=https://github.com/undefinedopcode/atlantis/releases/download/repodata/atlantis.repo
sudo dnf install atlantis
```

dnf always looks for `BASEURL/repodata/repomd.xml`, and release assets can't
be in folders. So the base is the releases' download address, the release
`repodata` holds the metadata, and the metadata names the package as
`rpm-x86_64/NAME.rpm`, an asset of the release `rpm-x86_64`.

## Building them yourself

```sh
scripts/build.sh                                  # bin/atlantis
packaging/deb/build.sh bin/atlantis /tmp/deb      # on Debian or Ubuntu: dpkg-dev, apt-utils
packaging/rpm/build.sh bin/atlantis /tmp/rpm      # with rpm-build, createrepo_c
```

With `GPG_KEY` set to a key in gpg's keyring, the packages and indexes are
signed. Build the binary on the oldest system it should run on, since glibc
only runs binaries built against the same or an older version.
