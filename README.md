# pam-fprintd-tpm-gnome-keyring

A minimal, hardened C PAM module (~95 lines) that automatically unlocks GNOME Keyring (gnome-keyring) after fingerprint authentication (fprintd) by unsealing your keyring password from a TPM 2.0 chip via systemd-creds.
• Works with or without Secure Boot: Automatically detects Secure Boot via EFI variables and binds to PCR 7 when enabled, or falls back to TPM Storage Root Key sealing when disabled.
• Any CPU architecture: Packages ship the C source and compile natively during installation (amd64, arm64, riscv64, etc.).
• Strictly scoped to fprintd: Verifies PAM_SERVICE == "gdm-fingerprint", runs systemd-creds directly via fork/execve with no shell, locks buffers in physical RAM (mlock + explicit_bzero), and fails safely (PAM_IGNORE) without ever blocking login.

Quick Install via Repository (Auto-Updates)


Debian / Ubuntu (apt)

bash```curl -fsSL https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg | sudo gpg --dearmor -o /usr/share/keyrings/pam-fprintd-tpm-gnome-keyring.gpg && \ echo "deb [signed-by=/usr/share/keyrings/pam-fprintd-tpm-gnome-keyring.gpg] https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg stable main" | sudo tee /etc/apt/sources.list.d/pam-fprintd-tpm-gnome-keyring.list && \ sudo apt update && sudo apt install -y pam-fprintd-tpm-gnome-keyring```
(If your Debian system uses su - instead of sudo, switch to root with su - first and run without sudo.)

Fedora / RHEL / openSUSE (dnf)

bash sudo tee /etc/yum.repos.d/pam-fprintd-tpm-gnome-keyring.repo << 'REPO' [pam-fprintd-tpm-gnome-keyring] name=pam-fprintd-tpm-gnome-keyring baseurl=https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg enabled=1 gpgcheck=0 repo_gpgcheck=1 gpgkey=https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg REPO sudo dnf install -y pam-fprintd-tpm-gnome-keyring 

Local Offline Package Install (From GitHub Releases)

• Debian / Ubuntu (apt):
  bash```sudo apt install ./pam-fprintd-tpm-gnome-keyring_0.0.0.1_all.deb```
• Fedora / openSUSE (dnf):
  bash```sudo dnf install ./pam-fprintd-tpm-gnome-keyring-0.0.0.1-1.noarch.rpm```   
• Direct RPM (rpm):
  bash```sudo rpm -Uvh ./pam-fprintd-tpm-gnome-keyring-0.0.0.1-1.noarch.rpm```
• Arch Linux (pacman):
  bash```sudo pacman -U ./pam-fprintd-tpm-gnome-keyring-0.0.0.1-1-any.pkg.tar.zst```

Build From Source

bash git clone https://github.com/Footdablit2310/pam-fprintd-tpm-gnome-keyring/releases cd pam-fprintd-tpm-gnome-keyring make && sudo make install sudo fprintd-tpm-seal "$USER" 
Add `/usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so` to `/etc/pam.d/gdm-fingerprint` immediately after `pam_fprintd.so` and before `pam_gnome_keyring.so`:
text```auth    requisite       pam_fprintd.so
auth    optional        /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
auth    optional        pam_gnome_keyring.so ```

Re-Sealing Your Password

If you change your login/keyring password, toggle Secure Boot, or update your BIOS/UEFI firmware, run:
bash```sudo fprintd-tpm-seal "$USER"``` 

Security Model

• Secure Boot Enabled: fprintd-tpm-seal detects Secure Boot and binds the TPM2 credential to PCR 7, blocking decryption if the boot chain is altered.
• Secure Boot Disabled: fprintd-tpm-seal encrypts the credential against the TPM 2.0 Storage Root Key without PCR 7. This prevents offline decryption if your drive is removed and read on another machine, though an attacker with physical access who boots a Live USB on the same machine could query the TPM unless full-disk encryption (LUKS) is enabled.

License

GNU General Public License v2.0 (GPL-2.0-only) — Copyright (C) 2026 Footdablit2310
