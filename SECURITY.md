# Security policy

yantra reads files from systems that may be compromised, so a crafted file
that makes it crash, hang, use unbounded memory, read outside `--root`, or
report a planted persistence entry as clean is a security bug. So is anything
that makes it write to the system it scans.

Report these privately through GitHub: on the repository page, open the
Security tab and choose "Report a vulnerability". Please do not open a public
issue for them. Include the yantra version, the command line, and the
smallest file or directory layout that reproduces it.

Detection gaps (a persistence technique yantra does not report at all) are
welcome as ordinary issues.

Only the latest release is supported.

## Verifying a release

Each release has `SHA256SUMS` and a signed build provenance attestation made
by GitHub Actions. With the GitHub CLI:

    sha256sum -c SHA256SUMS --ignore-missing
    gh attestation verify yantra-linux-amd64 --repo ashvinctrl/yantra
