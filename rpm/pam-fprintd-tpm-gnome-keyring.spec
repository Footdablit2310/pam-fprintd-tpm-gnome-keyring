Name:           pam-fprintd-tpm-gnome-keyring
Version:        @VERSION@
Release:        1%{?dist}
Summary:        Unlock GNOME Keyring automatically via TPM2 after fprintd login
License:        GPL-2.0-only
URL:            https://github.com/Footdablit2310/pam-fprintd-tpm-gnome-keyring

BuildArch:      noarch

Requires:       gcc, glibc-devel, pam-devel, glib2, systemd >= 250

%description
Lightweight PAM module using systemd-creds to unseal the user's GNOME
Keyring password from TPM 2.0 when authenticating via fprintd. Compiles
natively on installation for any CPU architecture.

%install
mkdir -p %{buildroot}/usr/src/%{name}
mkdir -p %{buildroot}/usr/local/bin
install -m 0644 %{_sourcedir}/pam_fprintd_tpm_gnome_keyring.c %{_sourcedir}/fprintd-tpm-verify.c %{buildroot}/usr/src/%{name}/
install -m 0755 %{_sourcedir}/fprintd-tpm-seal %{buildroot}/usr/local/bin/
install -m 0755 %{_sourcedir}/fprintd-tpm-unlock %{buildroot}/usr/local/bin/
install -m 0755 %{_sourcedir}/pam-fprintd-tpm-gnome-keyring-install %{buildroot}/usr/local/bin/

%post
/usr/local/bin/pam-fprintd-tpm-gnome-keyring-install

%preun
if [ "$1" -eq 0 ]; then
    PAM_FILE="/etc/pam.d/gdm-fingerprint"
    if [ -f "$PAM_FILE" ]; then
        sed -i '/pam_fprintd_tpm_gnome_keyring\.so/d' "$PAM_FILE"
    fi
    rm -f /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
    rmdir --ignore-fail-on-non-empty /usr/local/lib/security 2>/dev/null || true
fi

%files
/usr/src/%{name}/pam_fprintd_tpm_gnome_keyring.c
/usr/src/%{name}/fprintd-tpm-verify.c
/usr/local/bin/fprintd-tpm-seal
/usr/local/bin/fprintd-tpm-unlock
/usr/local/bin/pam-fprintd-tpm-gnome-keyring-install
