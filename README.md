# pam-fprintd-tpm-gnome-keyring

A small PAM module that supplies GNOME Keyring's login password after successful
GDM fingerprint authentication. The password is stored as a TPM2-protected
systemd credential; it is not stored in plaintext on disk.

## How it works

1. GDM completes fingerprint authentication through `pam_fprintd.so`.
2. This module runs only for the `gdm-fingerprint` PAM service.
3. It asks `systemd-creds` to decrypt the user's credential from
   `/etc/credstore.encrypted/`.
4. If decryption succeeds, it sets `PAM_AUTHTOK` for the following
   `pam_gnome_keyring.so` module.
5. The module always returns `PAM_IGNORE`; it never grants or denies login.

If a password token is already present, or any check/decryption fails, the
module leaves it unchanged and lets the normal PAM stack continue.

## Requirements

- Linux-PAM
- GDM configured to use the `gdm-fingerprint` PAM service
- `pam_fprintd.so` and `pam_gnome_keyring.so`
- systemd with `systemd-creds`
- A working TPM 2.0 device
- A compiler and PAM development headers when building/installing from source

## Install from the APT repository

Import the repository signing key:

```sh
curl -fsSL https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg |
  sudo gpg --dearmor -o /usr/share/keyrings/pam-fprintd-tpm-gnome-keyring.gpg
```

Add the repository (the repository URL is the `apt` directory, not the key):

```sh
echo "deb [signed-by=/usr/share/keyrings/pam-fprintd-tpm-gnome-keyring.gpg] https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/apt stable main" |
  sudo tee /etc/apt/sources.list.d/pam-fprintd-tpm-gnome-keyring.list
sudo apt update
sudo apt install pam-fprintd-tpm-gnome-keyring
```

## Install from the RPM repository

Create `/etc/yum.repos.d/pam-fprintd-tpm-gnome-keyring.repo`:

```ini
[pam-fprintd-tpm-gnome-keyring]
name=pam-fprintd-tpm-gnome-keyring
baseurl=https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://footdablit2310.github.io/pam-fprintd-tpm-gnome-keyring/KEY.gpg
```

Then install the package using your distribution's package manager.

## Build from source

The package version has one source of truth: the `VERSION` Make variable/environment
variable. It defaults to the value declared in `Makefile`, and can be overridden
without editing package metadata files:

```sh
git clone https://github.com/Footdablit2310/pam-fprintd-tpm-gnome-keyring.git
cd pam-fprintd-tpm-gnome-keyring

# Build using the default version
make deb rpm arch

# Override the version for this build
VERSION=1.2.3 make deb rpm arch

# Or pass it directly as a Make variable
make VERSION=1.2.3 deb rpm arch

# Build and install the PAM module
make
sudo make install
```

The build requires a C compiler, Linux-PAM development headers and systemd.
The Debian, RPM and Arch package metadata are generated from the same
`VERSION` value during packaging.

## First-time setup

During an interactive package installation or upgrade, the shared
`pam-fprintd-tpm-gnome-keyring-install` script compiles the PAM module and
displays a numbered list of eligible local desktop accounts. Select the account
whose GNOME Login Keyring should be unlocked.

The installer checks the credential for the selected account specifically.
If that account already has a credential, the installer asks whether you want
to overwrite it. Choosing No preserves the credential and treats that account's
setup as complete. Choosing Yes verifies the new password and encrypts a
replacement to a temporary file before atomically replacing the old credential.
A credential belonging to another account does not suppress setup for the
selected account.

If the selected account has no credential, the installer securely prompts for
that account's **GNOME Login Keyring password**. This is not necessarily the
same as the Linux account password. The password is verified against the
running GNOME Keyring daemon before it is encrypted for the TPM. If it is
incorrect, setup displays an error and repeats the password prompt; it does not
abort package installation. The password is never placed in command-line
arguments, environment variables, or a plaintext file.

During first-time setup, the selected account must have an active GNOME
session and a running GNOME Keyring daemon. The installer checks the Login
Keyring's lock state. If it is unlocked, it asks permission to lock it
temporarily; declining aborts setup without creating a credential.

The supplied password is checked directly against the running GNOME Keyring
daemon before TPM encryption. An incorrect password displays an error and
returns to the password prompt; it does not abort package installation.
Only a password accepted by the daemon is sealed to the TPM. Declining to lock an
already-unlocked Login Keyring aborts package setup; no new credential is written
and PAM integration is not enabled. The verification
helper communicates with the daemon over its per-user Unix control socket and
does not put the password in arguments, environment variables, or files.

PAM integration is enabled when at least one per-user credential exists. The
PAM module selects the credential matching the account authenticating through
GDM; accounts without a credential are left unaffected. If setup is skipped or
fails and no credential exists, integration remains disabled. Existing credentials are never overwritten without an explicit confirmation.
If replacement verification or TPM encryption fails, the old credential remains
in place.

Package managers may run installation hooks without an interactive terminal.
In that case, the installer does not prompt or create credentials; it preserves
PAM integration if credentials already exist and otherwise leaves it disabled.
To configure another account later, run the installer interactively:

```sh
sudo /usr/local/bin/pam-fprintd-tpm-gnome-keyring-install
```

If you need to create or replace a credential manually, run the sealing helper
as root and specify the account:

```sh
sudo fprintd-tpm-seal <username>
```

Secure Boot is bound to PCR 7 only when it is positively detected as enabled.
Otherwise, the credential is sealed to the local TPM without a PCR policy.
Changes to the TPM, firmware, Secure Boot policy, or boot measurements may
require sealing the credential again.

## Manually unlock the keyring

To request a manual unlock from an already-running GNOME desktop session, run this as the logged-in user (do not run the command itself with `sudo`):

```sh
fprintd-tpm-unlock
```

The command asks `sudo` for permission to decrypt the current user's TPM-sealed credential, then passes the password directly to `gnome-keyring-daemon --unlock` through a pipe. It does not write the password to a file. The user's GNOME session and an existing GNOME Keyring daemon must be running. This is a fallback for manual use; fingerprint-login PAM unlocking remains automatic.

## PAM configuration

The module must be placed after successful fingerprint authentication and
before GNOME Keyring's PAM module. For a GDM fingerprint stack, the relevant
auth entries are typically:

```pam
auth    requisite    pam_fprintd.so
auth    optional     /usr/local/lib/security/pam_fprintd_tpm_gnome_keyring.so
auth    optional     pam_gnome_keyring.so
```

Review your distribution's PAM stack before editing it. Do not copy this
example over an entire PAM configuration file: retain the distribution's
existing account, password, and session rules.

## Security notes

- The module is restricted to the exact PAM service name `gdm-fingerprint`.
- The credential file is root-owned and mode `0600`.
- The module invokes `systemd-creds` directly without a shell.
- Decryption failures do not change the result of fingerprint authentication.
- TPM-only sealing does not protect against a privileged attacker who can use
  the already-booted machine. Full-disk encryption and a trusted boot chain
  remain important.
- A successful fingerprint login makes the keyring password available to the
  PAM stack and the user's session, as required for automatic unlocking.

## Possible Problems

- If fingerprint keyring integration remains disabled, check that a TPM device is available and that a credential exists for the intended account in `/etc/credstore.encrypted/`.
- To replace an existing credential interactively, rerun the installer and answer Yes to its overwrite question. The manual helper also supports explicit replacement with `sudo fprintd-tpm-seal --overwrite <username>`; it keeps the old credential until the new one has been verified and encrypted successfully.

## License

GNU General Public License v2.0 only. See [LICENSE](LICENSE).
