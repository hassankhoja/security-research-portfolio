"""Non-destructive HTTP response posture checks. GET only; no auth or mutation."""
import argparse, json, sys
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

CHECKS = {
    "Strict-Transport-Security": "HSTS is recommended for HTTPS origins.",
    "Content-Security-Policy": "CSP can reduce the impact of content injection.",
    "X-Content-Type-Options": "Set nosniff to reduce MIME sniffing.",
    "Referrer-Policy": "Set an explicit referrer policy.",
    "Permissions-Policy": "Restrict browser features not required by the app.",
}

def inspect(url: str, timeout: float = 8.0) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Provide an absolute http:// or https:// URL.")
    request = Request(url, headers={"User-Agent": "SecurityResearchPortfolio/1.0"}, method="GET")
    try:
        response = urlopen(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        headers = {k.lower(): v for k, v in response.headers.items()}
        findings = [{"header": name, "present": name.lower() in headers,
                     "value": headers.get(name.lower()), "note": reason}
                    for name, reason in CHECKS.items()]
        final_url = response.geturl()
        return {"requested_url": url, "final_url": final_url,
                "status_code": response.status, "https": urlparse(final_url).scheme == "https",
                "headers": findings,
                "disclaimer": "Header presence is not proof of security; absence is not by itself proof of vulnerability."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        result = inspect(args.url, args.timeout)
    except (URLError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"URL: {result['final_url']} (HTTP {result['status_code']})")
        print(f"HTTPS: {'yes' if result['https'] else 'no'}")
        for item in result["headers"]:
            print(f"- {item['header']}: {'present' if item['present'] else 'missing'}")
        print(result["disclaimer"])
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
