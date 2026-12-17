#!/usr/bin/env python3
import argparse
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_RESPONSE_BYTES = 1024 * 1024


def https_origin(url: str) -> tuple[str, int]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname is None:
        raise ValueError("public health URLs must use HTTPS with a hostname")
    return parsed.hostname.lower(), parsed.port or 443


class HTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise RuntimeError("public health redirects must use HTTPS")
        if https_origin(req.full_url) != https_origin(newurl):
            raise RuntimeError("public health redirects must remain on the original HTTPS origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, timeout: float, allow_http: bool = False) -> tuple[int, bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ({"http", "https"} if allow_http else {"https"}):
        raise ValueError("public health URLs must use HTTPS")
    if parsed.hostname is None or parsed.username is not None or parsed.password is not None:
        raise ValueError("public health URLs must have a hostname and no embedded credentials")
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json,text/html;q=0.8", "User-Agent": "XGTX-health-monitor/1"},
    )
    context = ssl.create_default_context()
    handlers = [urllib.request.HTTPSHandler(context=context)]
    if not allow_http:
        handlers.append(HTTPSRedirectHandler())
    opener = urllib.request.build_opener(*handlers)
    with opener.open(request, timeout=timeout) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        if len(payload) > MAX_RESPONSE_BYTES:
            raise RuntimeError("health response exceeded 1 MiB")
        return response.status, payload


def check_indexer(url: str, timeout: float, allow_http: bool = False) -> dict:
    status, raw = fetch(url, timeout, allow_http)
    if status != 200:
        raise RuntimeError(f"indexer returned HTTP {status}")
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("indexer returned invalid JSON") from error
    height = payload.get("latest_height")
    if payload.get("ok") is not True or not isinstance(height, int) or isinstance(height, bool) or height < 0:
        raise RuntimeError("indexer health payload is invalid")
    return {"ok": True, "latest_height": height}


def check_site(url: str, timeout: float, allow_http: bool = False, required_text: str | None = None) -> dict:
    status, raw = fetch(url, timeout, allow_http)
    if status != 200:
        raise RuntimeError(f"site returned HTTP {status}")
    if not raw.strip():
        raise RuntimeError("site returned an empty response")
    if required_text is not None:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise RuntimeError("site returned invalid UTF-8") from error
        if required_text not in text:
            raise RuntimeError(f"site response did not contain required marker: {required_text}")
    return {"ok": True, "bytes": len(raw)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Check public XGTX HTTPS endpoints")
    parser.add_argument("--indexer-url", default="https://xgtxchain.com/indexer/health")
    parser.add_argument("--site-url", default="https://xgtxchain.com/about/")
    parser.add_argument("--status-url", default="https://xxgame-timexx.floot.app/status")
    parser.add_argument("--explorer-url", default="https://xxgame-timexx.floot.app/explorer")
    parser.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 60:
        parser.error("timeout must be greater than 0 and no more than 60 seconds")

    started = time.monotonic()
    result = {
        "indexer": check_indexer(args.indexer_url, args.timeout),
        "site": check_site(args.site_url, args.timeout),
        "status_page": check_site(
            # Floot serves the application shell first and renders the safety
            # gate copy client-side.  Check the stable document identity here;
            # the dynamic gate values are separately derived from indexer data.
            args.status_url, args.timeout, required_text="Network Status | XGTX Chain"
        ),
        "explorer": check_site(
            args.explorer_url, args.timeout, required_text="PUBLIC READ-ONLY INDEX"
        ),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
