# atlantis for Fedora and other rpm distributions, from a binary built by
# scripts/build.sh: packaging/rpm/build.sh passes the binary (atl_binary),
# the checkout (atl_root) and the version (atl_version). atlantis needs only
# the C library, which rpm finds itself.

Name:           atlantis
Version:        %{atl_version}
Release:        1
Summary:        Rex-compatible terminal session server
License:        MIT
URL:            https://github.com/undefinedopcode/atlantis
Suggests:       tmux tailscale

%global debug_package %{nil}
# No %changelog: the version says which commit it is.
%global source_date_epoch_from_changelog 0
# Built already: only stripped here (below).
%global __os_install_post %{nil}

%description
atlantis keeps terminal sessions running on a machine, to be attached from
Rex clients (Rex, PuddleJumper) and its own command line: sessions outlive
the clients that show them.

%install
install -Dm755 %{atl_binary} %{buildroot}%{_bindir}/atlantis
strip %{buildroot}%{_bindir}/atlantis
ln -s atlantis %{buildroot}%{_bindir}/atlantis-open
install -Dm644 %{atl_root}/LICENSE %{buildroot}%{_datadir}/licenses/%{name}/LICENSE

%files
%license %{_datadir}/licenses/%{name}/LICENSE
%{_bindir}/atlantis
%{_bindir}/atlantis-open
