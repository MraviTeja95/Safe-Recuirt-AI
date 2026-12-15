"""Fetch public HTTPS job pages without following unchecked network targets."""
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
from urllib3 import HTTPSConnectionPool
from urllib3.util import Timeout

_MAX_BYTES = 512 * 1024
_HOST_PATTERN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".onion", ".test", ".invalid", ".example", ".home.arpa")


def normalize_host(host):
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except (AttributeError, UnicodeError) as exc:
        raise ValueError("Use a normal public HTTPS job link.") from exc
    if not _HOST_PATTERN.fullmatch(host) or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError("Use a normal public HTTPS job link.")
    return host


def _public_endpoint(url):
    if len(url) > 2048 or any(ord(c) < 33 or ord(c) == 127 or c == "\\" for c in url):
        raise ValueError("Use a normal public HTTPS job link.")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username is not None or parts.password is not None or parts.port not in (None, 443):
        raise ValueError("Only public HTTPS links are supported.")
    host = normalize_host(parts.hostname)
    addresses = [r[4][0] for r in socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)]
    if not addresses or any(not ipaddress.ip_address(a).is_global or
                            ipaddress.ip_address(a).is_multicast
                            for a in addresses):
        raise ValueError("Only public job links are supported.")
    # Use IPv4 only, avoiding unsupported IPv6 routes in the hosting runtime.
    ip = addresses[0]
    path = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    return host, ip, path


def fetch_public_html(url):
    deadline = time.monotonic() + 12
    for _ in range(4):
        if time.monotonic() >= deadline:
            raise ValueError("The page took too long. Please paste the job text instead.")
        host, ip, path = _public_endpoint(url)
        # Pin the vetted address for transport while verifying the original TLS hostname.
        pool = HTTPSConnectionPool(ip, port=443, assert_hostname=host, server_hostname=host,
                                   cert_reqs="CERT_REQUIRED", timeout=Timeout(connect=3, read=3))
        response = None
        try:
            response = pool.urlopen("GET", path, redirect=False, retries=False,
                                    preload_content=False, headers={
                                        "Host": host, "Accept": "text/html,text/plain",
                                        "Accept-Encoding": "identity", "User-Agent": "SafeRecruitAI/1.0",
                                    })
            if 300 <= response.status < 400 and response.headers.get("Location"):
                url = urljoin(url, response.headers["Location"])
                continue
            kind = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            encoding = response.headers.get("Content-Encoding", "identity").lower()
            if response.status != 200 or kind not in {"text/html", "text/plain", "application/xhtml+xml"} or encoding != "identity":
                raise ValueError("This page could not be read. Paste the job text instead.")
            chunks = bytearray()
            for chunk in response.stream(16 * 1024, decode_content=False):
                chunks.extend(chunk)
                if len(chunks) > _MAX_BYTES or time.monotonic() > deadline:
                    raise ValueError("This page is too large or slow. Paste the job text instead.")
            return bytes(chunks)
        finally:
            if response is not None:
                response.close()
            pool.close()
    raise ValueError("The job link redirected too many times. Paste the text instead.")


def scrape_url_text(url):
    soup = BeautifulSoup(fetch_public_html(url), "html.parser")
    for element in soup(["script", "style", "nav", "footer", "header"]):
        element.decompose()
    return " ".join(soup.stripped_strings)[:20000]
