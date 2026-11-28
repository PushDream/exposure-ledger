"""Observations from a normal request to one configured web endpoint."""
import datetime as dt
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit, urlunsplit


def endpoint_url(value):
    if not isinstance(value, str) or not value or not value.isascii() or any(
        ord(c) < 33 or ord(c) == 127 or c == "\\" for c in value
    ):
        raise ValueError("enter an ASCII hostname or HTTP(S) URL without whitespace")
    parsed = urlsplit(value if "://" in value else "https://" + value)
    host = parsed.hostname
    if (parsed.scheme not in {"http", "https"} or not host or parsed.username is not None
            or "?" in value or "#" in value or parsed.port == 0):
        raise ValueError("endpoint must use HTTP(S) without credentials, query or fragment")
    if not re.fullmatch(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]+)?", parsed.netloc):
        raise ValueError("invalid endpoint authority")
    if ":" in host:
        ipaddress.IPv6Address(host)
        host = f"[{host}]"
    elif not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", s)
                 for s in host.rstrip(".").split(".")):
        raise ValueError("invalid hostname")
    if parsed.port is not None:
        host += f":{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path or "/", "", ""))


def check(state, detail, priority=None, action=None):
    return dict(state=state, detail=detail, priority=priority, action=action)


PAGE_SCOPE = "SQL injection, cross-site scripting (XSS), and access to another user's data remain untested."
ERROR_SAMPLE_BYTES = 32768
DB_DIAGNOSTIC = re.compile(rb"\b(?:SQLSTATE\[[0-9A-Z]{5}\]|sqlite3\.(?:OperationalError|IntegrityError)|"
                           rb"org\.postgresql\.util\.PSQLException|Microsoft\.Data\.SqlClient\.SqlException)(?!\w)", re.I)


def review_response(response, checks, timeout):
    kind = response.headers.get_content_type()
    if kind in {"text/html", "application/xhtml+xml"} and response.status not in (204, 205) and not 300 <= response.status < 400:
        policies = response.headers.get_all("Content-Security-Policy", [])
        if any(p.strip() for p in policies):
            checks["csp_header"] = check("pass", "HTML response included a Content-Security-Policy header. Policy strength was not evaluated.")
        else:
            checks["csp_header"] = check("review", "HTML response omitted the enforcing Content-Security-Policy header.",
                                         "review", "Review the page's script policy and configure the response header where appropriate.")
    if response.status < 500:
        return "Reviewed response headers. Database diagnostic sampling applies to server-error responses."
    if (kind not in {"text/html", "text/plain", "application/xhtml+xml", "application/json"} and not kind.endswith("+json")
            or response.getheader("Content-Encoding", "identity").lower().strip() != "identity"):
        return "Skipped database diagnostic sampling for this response encoding or media type."
    sample = bytearray()
    deadline = time.monotonic() + timeout
    try:
        while len(sample) < ERROR_SAMPLE_BYTES and time.monotonic() < deadline:
            chunk = response.read1(ERROR_SAMPLE_BYTES - len(sample))
            if not chunk:
                break
            sample.extend(chunk)
    except (OSError, http.client.HTTPException):
        return "The server-error body was interrupted. Database diagnostics could not be assessed."
    if DB_DIAGNOSTIC.search(sample):
        checks["database_diagnostic"] = check("review", "Database diagnostic text appeared in the server-error response.",
                                              "review", "Return a generic error to visitors and keep diagnostic details in server logs.")
    return f"Inspected {len(sample)} bytes of the server-error response for recognizable database diagnostics."


def observe(url, timeout=8, *, inspect_page=False):
    parsed = urlsplit(url)
    secure = parsed.scheme == "https"
    checks = {"https": check("pass", "HTTPS configured") if secure else
              check("fail", "Endpoint uses cleartext HTTP", "review", "Configure an HTTPS URL.")}
    observation = dict(url=url, observed=dt.datetime.now(dt.timezone.utc).isoformat(), checks=checks)
    checks["response"] = check("unknown", "No HTTP response observed")
    if secure:
        for key in ("certificate", "expiry", "hsts"):
            checks[key] = check("unknown", "No verified observation")
    if inspect_page:
        observation["page_review"] = "No HTTP response was available for page review."
    for method in (("GET",) if inspect_page else ("HEAD", "GET")):
        if secure:
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=timeout,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
        try:
            conn.connect()
            observation["peer"] = conn.sock.getpeername()[0]
            if secure:
                checks["certificate"] = check("pass", "Certificate verified for the configured host")
                observation["tls_version"] = conn.sock.version()
                expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(
                    conn.sock.getpeercert()["notAfter"]), dt.timezone.utc)
                observation["expires"] = expires.isoformat()
                days = (expires - dt.datetime.now(dt.timezone.utc)).days
                checks["expiry"] = (check("fail", f"Expires in {days} days", "high",
                                          "Check certificate renewal and deploy the renewed chain.")
                                    if days < 14 else check("pass", f"Expires in {days} days"))
            conn.request(method, parsed.path, headers={"User-Agent": "ExposureLedger/2",
                                                       "Connection": "close"})
            with conn.getresponse() as response:
                if method == "HEAD" and response.status in (405, 501):
                    continue
                status = response.status
                observation.update(method=method, http_status=status)
                if status >= 500:
                    checks["response"] = check("fail", f"HTTP {status}", "high",
                                                "Inspect service and reverse proxy logs.")
                elif status >= 400:
                    checks["response"] = check("review", f"HTTP {status}", "review",
                                               "Confirm this endpoint should return that access status.")
                else:
                    checks["response"] = check("pass", f"HTTP {status}")
                if secure:
                    # Browsers use the first STS field. Duplicate max-age directives invalidate it.
                    policy = (response.headers.get_all("Strict-Transport-Security") or [""])[0]
                    directives = [s.strip() for s in policy.split(";")]
                    ages = [d for d in directives if d.split("=", 1)[0].strip().lower() == "max-age"]
                    age = re.fullmatch(r'max-age\s*=\s*(?:"([0-9]+)"|([0-9]+))', ages[0], re.I) if len(ages) == 1 else None
                    enabled = age and (age[1] or age[2]).strip("0")
                    checks["hsts"] = (check("pass", "Positive HSTS max-age observed") if enabled else
                                      check("fail", "No positive HSTS max-age observed", "review",
                                            "Review HSTS for browser-facing HTTPS services."))
                if inspect_page:
                    observation["page_review"] = review_response(response, checks, timeout)
                break
        except ssl.SSLCertVerificationError as err:
            action = "Verify the hostname, certificate chain and client trust store."
            if err.verify_message == "certificate has expired":
                action = "Check expiry dates in the certificate chain and renew the expired certificate."
                checks["expiry"] = check("unknown", "TLS verification reported an expired certificate in the chain. "
                                                    "The endpoint certificate's exact expiry date was unavailable.")
            checks["certificate"] = check("fail", err.verify_message, "high",
                                          action)
            break
        except (OSError, http.client.HTTPException) as err:
            if isinstance(err, ConnectionResetError):
                detail = f"Connection reset before an HTTP response was received ({err})."
                action = "Retry from this machine and compare with a known working URL."
                if secure and checks["certificate"]["state"] == "unknown":
                    action += " The connection ended before certificate verification completed."
            else:
                kind = "DNS lookup failed" if isinstance(err, socket.gaierror) else "Connection or request failed"
                detail, action = f"{kind}: {err}", "Check service availability from this machine."
            checks["response"] = check("unknown", detail, "high", action)
            break
        finally:
            conn.close()
    return observation


def compare(previous, current):
    changes = []
    for service in sorted(previous.keys() | current.keys()):
        old, new = previous.get(service), current.get(service)
        if not old or not new or old["url"] != new["url"]:
            changes.append(dict(service=service, check="endpoint", before=old and old["url"],
                                after=new and new["url"]))
            continue
        for key in sorted(old["checks"].keys() | new["checks"].keys()):
            before = old["checks"].get(key, {}).get("state", "unknown")
            after = new["checks"].get(key, {}).get("state", "unknown")
            if before != after:
                changes.append(dict(service=service, check=key, before=before, after=after))
        if old.get("http_status") and new.get("http_status") and old["http_status"] != new["http_status"]:
            changes.append(dict(service=service, check="http_status", before=old["http_status"],
                                after=new["http_status"]))
    return changes
