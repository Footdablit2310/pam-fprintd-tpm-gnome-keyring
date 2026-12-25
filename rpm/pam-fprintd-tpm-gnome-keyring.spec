Name:           pam-fprintd-tpm-gnome-keyring
Version:        @VERSION@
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
install -m 0755 %{_sourcedir}/fprintd-tpm-unlock %{buildroot}/usr/local/bin/

%post
set -e
OUT_DIR="/usr/local/lib/security"
OUT_SO="$OUT_DIR/pam_fprintd_tpm_gnome_keyring.so"
SRC_FILE="/usr/src/%{name}/pam_fprintd_tpm_gnome_keyring.c"
PAM_FILE="/etc/pam.d/gdm-fingerprint"
CRED_DIR="/etc/credstore.encrypted"

has_credential() {
    for credential in "$CRED_DIR"/fprintd-gnome-keyring-*.cred; do
        [ -f "$credential" ] && return 0
    done
    return 1
}

echo "Compiling the fingerprint keyring module for $(uname -m)..."
mkdir -p "$OUT_DIR"
gcc -fPIC -shared -Wall -Wextra -Werror -O2 "$SRC_FILE" -o "$OUT_SO" -lpam
chmod 0755 "$OUT_SO"
chown root:root "$OUT_SO"

if ! has_credential; then
    if [ -e /dev/tpmrm0 ] || [ -e /dev/tpm0 ]; then
        if { exec 3<>/dev/tty; } 2>/dev/null; then
            TARGET_USER=""
            printf '%s' "Enter the Linux username for GNOME Keyring setup: " >&3
            if IFS= read -r TARGET_USER <&3 && [ -n "$TARGET_USER" ]; then
                if /usr/local/bin/fprintd-tpm-seal "$TARGET_USER" <&3 >&3 2>&3; then
                    :
                else
                    printf '%s\n' "TPM keyring setup did not complete. Fingerprint keyring integration remains disabled." >&3
                fi
            else
                printf '%s\n' "No username was entered. Fingerprint keyring integration remains disabled." >&3
            fi
            exec 3>&-
        else
            echo "Interactive TPM keyring setup was skipped; no terminal is available."
        fi
    else
        echo "No TPM device was found; fingerprint keyring integration remains disabled."
    fi
fi

if has_credential; then
    if [ -f "$PAM_FILE" ] && ! grep -q "pam_fprintd_tpm_gnome_keyring.so" "$PAM_FILE"; then
        cp -n "$PAM_FILE" "$PAM_FILE.bak.pam-fprintd-tpm"
        sed -i '/pam_fprintd\\.so/a auth    optional        /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so' "$PAM_FILE"
    fi
elif [ -f "$PAM_FILE" ]; then
    sed -i '/pam_fprintd_tpm_gnome_keyring\\.so/d' "$PAM_FILE"
fi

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
/usr/local/bin/fprintd-tpm-seal
/usr/local/bin/fprintd-tpm-unlock
