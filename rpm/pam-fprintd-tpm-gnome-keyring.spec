Name:           pam-fprintd-tpm-gnome-keyring
Version:        0.0.0.1
Release:        1%{?dist}
Summary:        Unlock GNOME Keyring automatically via TPM2 after fprintd login
License:        GPL-2.0-only
URL:            https://github.com/Footdablit2310/pam-fprintd-tpm-gnome-keyring

BuildArch:      noarch

Requires:       gcc, glibc-devel, pam-devel, systemd >= 250

%description
Lightweight PAM module using systemd-creds to unseal the user's GNOME
Keyring password from TPM 2.0 when authenticating via fprintd. Compiles
natively on installation for any CPU architecture.

%install
mkdir -p %{buildroot}/usr/src/%{name}
mkdir -p %{buildroot}/usr/local/bin
install -m 0644 %{_sourcedir}/pam_fprintd_tpm_gnome_keyring.c %{buildroot}/usr/src/%{name}/
install -m 0755 %{_sourcedir}/fprintd-tpm-seal %{buildroot}/usr/local/bin/
%post
mkdir -p /usr/local/lib/security
gcc -fPIC -shared -Wall -Wextra -Werror -O2 /usr/src/%{name}/pam_fprintd_tpm_gnome_keyring.c -o /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so -lpam
chmod 0755 /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
chown root:root /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
PAM_FILE="/etc/pam.d/gdm-fingerprint"
if [ -f "$PAM_FILE" ] && ! grep -q "pam_fprintd_tpm_gnome_keyring.so" "$PAM_FILE"; then
cp "$PAM_FILE" "${PAM_FILE}.bak.pam-fprintd-tpm"
sed -i '/pam_fprintd.so/a auth    optional        /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so' "$PAM_FILE"
fi
if [ -e /dev/tpmrm0 ]; then
if [ -t 0 ] || [ -e /dev/tty ]; then
/usr/local/bin/fprintd-tpm-seal </dev/tty >/dev/tty 2>&1 || 
echo "Note: Run 'sudo fprintd-tpm-seal ' to seal your password."
else
echo "Run 'sudo fprintd-tpm-seal ' to seal your password."
fi
fi
%preun
if [ "$1" -eq 0 ]; then
PAM_FILE="/etc/pam.d/gdm-fingerprint"
[ -f "$PAM_FILE" ] && sed -i '/pam_fprintd_tpm_gnome_keyring.so/d' "$PAM_FILE"
rm -f /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
rmdir --ignore-fail-on-non-empty /usr/local/lib/security 2>/dev/null || true
fi
%files
/usr/src/%{name}/pam_fprintd_tpm_gnome_keyring.c
/usr/local/bin/fprintd-tpm-seal
