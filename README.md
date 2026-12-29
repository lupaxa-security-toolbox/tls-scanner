<p align="center">
  <a href="https://github.com/lupaxa-security-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/security-toolbox/readme-logo.png" alt="Security Toolbox" />
  </a>
</p>

<h1 align="center">TLS Scanner</h1>

TLS Scanner probes a TLS server and reports which protocol versions and cipher suites the server accepts. The scan does not verify the server certificate.

The library import is `lupaxa.tls_scanner`. The command is `tls-scanner`.

## Install

Python 3.11 or newer. The runtime dependency is Rich, which draws the progress bar and the result tables.

```bash
pip install lupaxa-tls-scanner
```

## Library

```python
from lupaxa.tls_scanner import scan

result = scan("example.com")
print(result["protocols"])
print(result["ciphers"])

accepted = scan("example.com", accepted_only=True)
print(accepted["ciphers"])
```

`scan` returns a dictionary. `certificate_verified` is always `false`.

> **Note:** The scan turns off hostname checks and certificate verification so a bad certificate does not hide the cipher result. The result does not include a certificate summary.

## Command Line

Print protocol and cipher tables. A terminal shows a progress bar on stderr while the probes run, then coloured tables. `accepted` is green, `rejected` is dim,
`unavailable` is yellow, and `connection_error` is red. `NO_COLOR` turns the colour off.

```bash
tls-scanner example.com
```

Print the scan dictionary as JSON:

```bash
tls-scanner example.com --json
```

Show only accepted cipher suites. The same filter applies to the table and to `--json`:

```bash
tls-scanner example.com --accepted
```

`--port` defaults to 443. `--timeout` defaults to 5 seconds.

## Development

```bash
make init
make python-check
```

<a href="https://github.com/the-lupaxa-project">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
