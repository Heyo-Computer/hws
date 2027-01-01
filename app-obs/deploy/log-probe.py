"""Run outside app-obs. Exit zero only when this probe is searchable."""

import argparse
import http.client
import json
import os
import secrets
import signal
import ssl
import sys
import time
from urllib.parse import urlsplit


class ProbeError(Exception):
    """Only fixed reason codes, never exception text from the network."""


class CollectorError(Exception):
    def __init__(self, status):
        self.status = status


def expired(*_):
    raise ProbeError("deadline_exceeded")


def request(origin, path, token, deadline, body=None):
    # Never follow a redirect with a collector credential.
    url = urlsplit(origin)
    if not url.hostname or url.username or url.path not in ("", "/") or url.query or url.fragment:
        raise ValueError("expected a collector origin")
    if url.scheme == "https":
        transport = http.client.HTTPSConnection
    elif url.scheme == "http" and url.hostname in ("127.0.0.1", "::1", "localhost"):
        transport = http.client.HTTPConnection
    else:
        raise ValueError("remote probes require HTTPS")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        expired()
    conn = transport(url.hostname, url.port, timeout=min(10, remaining))
    try:
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        conn.request("POST" if body else "GET", path, json.dumps(body) if body else None, headers)
        response = conn.getresponse()
        if response.status != (202 if body else 200):
            raise CollectorError(response.status)
        try:
            result = json.loads(response.read(65536))
        except (ValueError, RecursionError):
            raise ProbeError("invalid_response") from None
        if not isinstance(result, dict):
            raise ProbeError("invalid_response")
        return result
    finally:
        conn.close()


def probe(args, deadline, report):
    trace = secrets.token_hex(16)
    span = secrets.token_hex(8)
    marker = "hmonitor-" + secrets.token_hex(16)
    record = {"source": "hmonitor", "message": marker, "trace_id": trace,
              "fields": {"span_id": span, "request_id": marker}}
    write = os.environ.get("APP_OBS_INGEST_TOKEN")
    read = os.environ.get("APP_OBS_API_TOKEN")
    if not write or not read or write == read:
        raise ProbeError("invalid_credentials")
    report["stage"] = "ingest"
    result = request(args.ingest or args.api, "/ingest", write, deadline,
                     {"deployment": "_hmonitor", "records": [record]})
    if result.get("accepted") != 1 or result.get("dropped") or result.get("rejected"):
        raise ProbeError("not_accepted")
    report.update(stage="search", accepted=True, searchable=False)
    path = f"/api/deployments/_hmonitor/logs?window=15m&limit=1&trace_id={trace}"
    delay = args.initial_backoff
    while time.monotonic() < deadline:
        report["search_attempts"] += 1
        try:
            rows = request(args.api, path, read, deadline).get("rows")
        except CollectorError as error:
            if error.status not in (408, 429, 500, 502, 503, 504):
                raise
            report["last_search_error"] = f"http_{error.status}"
        except ssl.SSLCertVerificationError:
            raise
        except (OSError, http.client.IncompleteRead, http.client.RemoteDisconnected):
            report["last_search_error"] = "transport_error"
        else:
            if not isinstance(rows, list) or (rows and not isinstance(rows[0], dict)):
                raise ProbeError("invalid_response")
            if rows:
                row = rows[0]
                if (row.get("trace_id"), row.get("span_id"), row.get("request_id"), row.get("message")) != (
                    trace, span, marker, marker
                ):
                    raise ProbeError("correlation_mismatch")
                if time.monotonic() >= deadline:
                    expired()
                report.update(status="found", searchable=True)
                return
            report["last_search_error"] = "empty_results"
        time.sleep(min(delay, max(0, deadline - time.monotonic())))
        delay = min(args.max_backoff, delay * 2)
    expired()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", help="collector API origin")
    parser.add_argument("--ingest", help="separate ingest origin, if needed")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--initial-backoff", type=float, default=1, help="initial retry delay in seconds (default 1)")
    parser.add_argument("--max-backoff", type=float, default=8, help="maximum retry delay in seconds (default 8)")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 900:
        parser.error("timeout must be 1–900 seconds")
    if not 0.1 <= args.initial_backoff <= args.max_backoff <= 900:
        parser.error("require 0.1 <= initial-backoff <= max-backoff <= 900 seconds")
    report = dict(status="failed", stage="configuration", accepted=False, searchable=None, search_attempts=0)
    # Socket timeouts alone cannot bound DNS lookups or a slow trickle of bytes.
    signal.signal(signal.SIGALRM, expired)
    start = time.monotonic()
    try:
        signal.setitimer(signal.ITIMER_REAL, args.timeout)
        probe(args, start + args.timeout, report)
    except ProbeError as error:
        report["reason"] = str(error)
    except CollectorError as error:
        report.update(reason="http_error", http_status=error.status)
    except ValueError:
        report["reason"] = "invalid_configuration"
    except (OSError, http.client.HTTPException):
        report["reason"] = "transport_error"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    report["latency_ms"] = round((time.monotonic() - start) * 1000)
    failed = "reason" in report
    print(json.dumps(report), file=sys.stderr if failed else sys.stdout)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
