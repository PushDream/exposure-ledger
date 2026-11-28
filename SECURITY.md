# Security

Please report a vulnerability in Exposure Ledger privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for it.

Useful reports name the command and inventory shape involved, what an attacker controls (an SBOM, an advisory feed response, a page the ledger fetched, a report file opened in the browser interface), and what they gain.

The ledger reads untrusted input by design: SBOMs, OSV, CISA KEV and FIRST responses, certificate logs, Shodan InternetDB and the HTTP responses of the endpoints it checks. Problems in how it handles any of these are in scope.
