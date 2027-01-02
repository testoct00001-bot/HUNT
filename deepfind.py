#!/usr/bin/env python3
"""
deepfind.py - deep, scope-strict, passive reconnaissance and live crawling.

Usage:
    python3 deepfind.py [SEED_FILE] DOMAIN [-o OUTPUT_DIR] [options]
    python3 deepfind.py dell.com -o NEWFIND

Only observed data is emitted. No brute-force or guessed path wordlists are used.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import codecs
import heapq
import html
import json
import logging
import os
import posixpath
import random
import re
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import parse_qsl, quote, quote_plus, urljoin, urlsplit, urlunsplit

try:
    import aiohttp
except ImportError:  # pragma: no cover
    print("deepfind requires aiohttp: python3 -m pip install aiohttp", file=sys.stderr)
    raise

__version__ = "1.0.0"
TOOL_NAME = "deepfind"

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

GENERATED_FILES = [
    "subdomains.txt", "urls.txt", "endpoints.txt", "api_endpoints.txt",
    "js_files.txt", "files.txt", "live_urls.txt", "http_status.tsv",
    "findings.jsonl", "sources_status.tsv", "summary.json", "summary.txt",
    "dorks.txt", "manual_portals.txt", "portals.md", "run.log", "state.json",
]

TEXT_EXTENSIONS = {
    "html", "htm", "shtml", "xhtml", "js", "mjs", "cjs", "jsx", "ts", "tsx",
    "css", "json", "jsonp", "map", "xml", "txt", "text", "csv", "tsv", "md",
    "yaml", "yml", "ini", "conf", "config", "cfg", "env", "log", "manifest",
    "webmanifest", "rss", "atom", "svg", "php", "asp", "aspx", "jsp", "jspx",
    "cfm", "cgi", "pl", "py", "rb", "do", "action", "graphql", "gql", "ndjson",
    "jsonl", "properties", "toml", "lock", "gitignore", "htaccess",
}
JS_EXTENSIONS = {"js", "mjs", "cjs", "jsx", "map"}
PAGE_EXTENSIONS = {"html", "htm", "shtml", "xhtml", "php", "asp", "aspx", "jsp", "jspx", "cfm", "cgi", "do", "action"}
FILE_EXTENSIONS = {
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "map", "json", "jsonp", "xml", "txt",
    "csv", "tsv", "md", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip",
    "tar", "gz", "tgz", "rar", "7z", "bz2", "war", "jar", "ear", "apk", "ipa",
    "sql", "db", "sqlite", "bak", "backup", "old", "orig", "save", "swp", "tmp",
    "log", "env", "ini", "conf", "config", "cfg", "yml", "yaml", "toml", "properties",
    "pem", "crt", "cer", "key", "p12", "pfx", "jks", "ovpn", "rdp", "vmdk", "ova",
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "tiff", "mp3", "mp4",
    "wav", "avi", "mov", "webm", "woff", "woff2", "ttf", "eot", "otf", "css",
}
MIME_EXCLUDE_PREFIXES = ("data:", "mailto:", "javascript:", "tel:", "sms:", "blob:",
                         "about:", "view-source:", "file:", "ftp:", "ws:", "wss:", "cid:")
BARE_PATH_PREFIXES = {
    "api", "apis", "api-v1", "api-v2", "rest", "graphql", "gql", "v1", "v2", "v3",
    "v4", "v5", "v6", "v7", "v8", "v9", "assets", "static", "cdn", "content", "media",
    "js", "css", "images", "image", "img", "fonts", "font", "uploads", "upload",
    "files", "file", "download", "downloads", "docs", "doc", "auth", "oauth", "oauth2",
    "login", "logout", "signin", "signup", "admin", "search", "user", "users",
    "account", "accounts", "service", "services", "internal", "gateway", "portal",
    "dashboard", "config", "settings", "swagger", "openapi", "health", "status",
    "metrics", "debug", "actuator", "data", "query", "web", "app", "ui", "scripts",
    "styles", "vendor", "bundles", "public", "private", "secure", "sso", "idp",
    "callback", "webhook", "webhooks", "proxy", "ws", "socket", "socket.io",
    "notifications", "events", "orders", "products", "catalog", "checkout", "cart",
    "payment", "payments", "session", "sessions", "profile", "profiles", "manage",
    "management", "console", "support", "help", "resources", "resource", "storage",
    "reports", "report", "analytics", "tracking", "track", "telemetry", "collect",
    "collector", "ingest", "export", "import", "sync", "jobs", "job", "tasks", "task",
    "forms", "form", "submit", "feedback", "contact", "newsletter", "subscribe",
    "unsubscribe", "redirect", "redirects", "link", "links", "url", "urls", "short",
    "tiny", "r", "c", "p", "s", "t", "u", "en", "us", "uk", "de", "fr", "jp", "cn",
    "au", "ca", "in", "br", "mx", "sg", "it", "es", "nl", "se", "ch", "kr", "tw",
}
BARE_FILE_RE = re.compile(
    r"^[A-Za-z0-9_.~-]+\.(?:js|mjs|cjs|json|jsonp|map|xml|txt|html?|css|php|aspx?|jsp|"
    r"env|ya?ml|ini|conf|config|bak|old|sql|csv|log|pdf|zip|tar|gz|tgz|war|jar|xml|"
    r"swf|svg|png|jpe?g|gif|ico|woff2?)(?:\?[^\s]*)?$", re.I,
)
API_PATH_RE = re.compile(
    r"(?:^|/)(?:api|apis|api-\d+|rest|graphql|gql|v\d+|swagger|swagger-ui|openapi|"
    r"oauth2?|auth|token|ws|websocket|rpc|grpc|actuator)(?:/|$|\.|-)", re.I,
)
API_QUERY_HINTS = {"api", "apikey", "api_key", "access_token", "token", "format", "callback", "jsonp", "graphql", "query"}

RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}

KAEFERJAEGER_PROVIDERS = ("amazon", "digitalocean", "google", "microsoft", "oracle")
KAEFERJAEGER_SNI_URL = "https://kaeferjaeger.gay/sni-ip-ranges/{provider}/ipv4_merged_sni.txt"

DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "com.au", "net.au",
    "org.au", "edu.au", "gov.au", "co.jp", "ne.jp", "or.jp", "go.jp", "com.br",
    "com.cn", "com.sg", "com.mx", "com.tr", "com.tw", "com.hk", "com.ar", "com.co",
    "co.in", "net.in", "org.in", "co.nz", "net.nz", "co.za", "co.kr", "or.kr",
    "com.my", "com.ph", "com.vn", "com.pk", "com.eg", "com.sa", "com.ua", "com.pl",
    "com.ru", "co.il", "co.th", "co.id", "com.pe", "com.ve", "com.ng", "com.gh",
    "com.es", "com.fr", "com.de", "com.it", "com.pt", "com.gr", "com.se", "com.ch",
    "com.at", "com.be", "com.dk", "com.fi", "com.no", "com.ie", "com.uy", "com.py",
    "com.do", "com.gt", "com.sv", "com.ni", "com.pa", "com.pr", "com.ec", "com.bo",
    "com.cu", "com.jm", "com.tt", "com.bz", "com.gy", "com.sr", "com.cy", "com.mt",
    "com.lb", "com.jo", "com.kw", "com.qa", "com.bh", "com.om", "com.ye", "com.iq",
    "com.af", "com.bd", "com.np", "com.lk", "com.mm", "com.kh", "com.la", "com.bn",
    "com.mo", "com.tj", "com.kg", "com.uz", "com.tm", "com.az", "com.ge", "com.am",
    "com.by", "com.kz", "com.md", "com.ro", "com.hr", "com.rs", "com.ba", "com.mk",
    "com.al", "com.cy", "com.mt", "com.is", "com.li", "com.lu", "com.mc", "com.sm",
    "com.va", "co.at", "or.at", "ac.at", "gv.at", "co.hu", "com.es", "nom.es",
    "org.es", "gob.es", "edu.es", "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "com.ng", "org.ng", "gov.ng",
    "co.ke", "or.ke", "go.ke", "co.tz", "co.ug", "co.zw", "co.zm", "co.bw", "co.ao",
    "co.mz", "co.ma", "co.il", "org.il", "ac.il", "gov.il", "co.th", "or.th", "ac.th",
    "go.th", "in.th", "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
    "com.my", "org.my", "net.my", "edu.my", "gov.my", "com.sg", "org.sg", "net.sg",
    "edu.sg", "gov.sg", "com.ph", "org.ph", "net.ph", "edu.ph", "gov.ph",
    "com.vn", "org.vn", "net.vn", "edu.vn", "gov.vn", "com.pk", "org.pk", "net.pk",
    "edu.pk", "gov.pk", "com.bd", "org.bd", "net.bd", "edu.bd", "gov.bd",
    "com.np", "org.np", "net.np", "edu.np", "gov.np", "com.lk", "org.lk", "net.lk",
    "edu.lk", "gov.lk", "com.mx", "org.mx", "net.mx", "edu.mx", "gob.mx",
    "com.ar", "org.ar", "net.ar", "edu.ar", "gob.ar", "com.br", "org.br", "net.br",
    "edu.br", "gov.br", "com.co", "org.co", "net.co", "edu.co", "gov.co",
    "com.pe", "org.pe", "net.pe", "edu.pe", "gob.pe", "com.ve", "org.ve", "net.ve",
    "edu.ve", "gob.ve", "com.ec", "org.ec", "net.ec", "edu.ec", "gob.ec",
    "com.uy", "org.uy", "net.uy", "edu.uy", "gub.uy", "com.py", "org.py", "net.py",
    "edu.py", "gov.py", "com.bo", "org.bo", "net.bo", "edu.bo", "gob.bo",
    "com.do", "org.do", "net.do", "edu.do", "gob.do", "com.gt", "org.gt", "net.gt",
    "edu.gt", "gob.gt", "com.sv", "org.sv", "edu.sv", "gob.sv", "com.ni", "org.ni",
    "edu.ni", "gob.ni", "com.pa", "org.pa", "edu.pa", "gob.pa", "com.pr", "org.pr",
    "edu.pr", "gov.pr", "com.cu", "org.cu", "edu.cu", "gob.cu", "com.jm", "org.jm",
    "edu.jm", "gov.jm", "com.tt", "org.tt", "edu.tt", "gov.tt", "com.bz", "org.bz",
    "edu.bz", "gov.bz", "com.gy", "org.gy", "edu.gy", "gov.gy", "com.sr", "org.sr",
    "edu.sr", "gov.sr", "com.cy", "org.cy", "edu.cy", "gov.cy", "com.mt", "org.mt",
    "edu.mt", "gov.mt", "com.tr", "org.tr", "net.tr", "edu.tr", "gov.tr", "gen.tr",
    "com.ua", "org.ua", "net.ua", "edu.ua", "gov.ua", "in.ua", "kiev.ua", "com.ru",
    "org.ru", "net.ru", "pp.ru", "com.pl", "org.pl", "net.pl", "edu.pl", "gov.pl",
    "com.cz", "org.cz", "net.cz", "edu.cz", "gov.cz", "com.sk", "org.sk", "net.sk",
    "edu.sk", "gov.sk", "com.hr", "org.hr", "net.hr", "edu.hr", "gov.hr",
    "com.rs", "org.rs", "net.rs", "edu.rs", "gov.rs", "com.ba", "org.ba", "net.ba",
    "edu.ba", "gov.ba", "com.mk", "org.mk", "net.mk", "edu.mk", "gov.mk",
    "com.al", "org.al", "net.al", "edu.al", "gov.al", "com.gr", "org.gr", "net.gr",
    "edu.gr", "gov.gr", "com.pt", "org.pt", "net.pt", "edu.pt", "gov.pt",
    "com.es", "org.es", "nom.es", "gob.es", "edu.es", "com.fr", "asso.fr", "nom.fr",
    "gouv.fr", "com.de", "com.it", "org.it", "edu.it", "gov.it", "com.nl", "org.nl",
    "net.nl", "edu.nl", "gov.nl", "com.be", "org.be", "net.be", "edu.be", "gov.be",
    "com.lu", "org.lu", "net.lu", "edu.lu", "gov.lu", "com.ch", "org.ch", "net.ch",
    "edu.ch", "gov.ch", "com.at", "org.at", "net.at", "edu.at", "gv.at", "co.at",
    "or.at", "com.se", "org.se", "net.se", "edu.se", "gov.se", "com.no", "org.no",
    "net.no", "edu.no", "gov.no", "com.dk", "org.dk", "net.dk", "edu.dk", "gov.dk",
    "com.fi", "org.fi", "net.fi", "edu.fi", "gov.fi", "com.ie", "org.ie", "net.ie",
    "edu.ie", "gov.ie", "com.is", "org.is", "net.is", "edu.is", "gov.is",
    "com.co.uk", "co.uk", "org.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "sch.uk", "ac.uk", "gov.uk", "nhs.uk", "police.uk", "mod.uk",
}


# ---------------------------------------------------------------------------
# Normalization and scope helpers
# ---------------------------------------------------------------------------

def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_domain(value: str) -> Optional[str]:
    """Turn user input (domain or URL) into a lowercase ASCII apex/scope domain."""
    if not value:
        return None
    s = html.unescape(str(value)).strip().strip("\"'")
    if "://" in s:
        try:
            host = urlsplit(s).hostname or ""
        except ValueError:
            return None
    else:
        s = s.split("/", 1)[0].strip().rstrip(".")
        if s.startswith("*."):
            s = s[2:]
        if "@" in s:
            s = s.rsplit("@", 1)[1]
        if s.count(":") == 1:
            s = s.split(":", 1)[0]
        host = s
    host = host.strip().strip(".").lower()
    if not host:
        return None
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii").lower()
        except Exception:
            return None
    if not DOMAIN_RE.match(host):
        return None
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return None
    return host


def normalize_host(raw: Any, domain: Optional[str] = None) -> Optional[str]:
    """Normalize a hostname / wildcard / host:port string. Returns None if invalid."""
    if raw is None:
        return None
    s = html.unescape(str(raw)).strip().strip("\"'`")
    if not s:
        return None
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return None
    if s.startswith("*."):
        s = s[2:]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    s = s.strip().rstrip(".").lower()
    if not s or any(ord(c) > 127 for c in s):
        try:
            s = s.encode("idna").decode("ascii").lower().rstrip(".")
        except Exception:
            return None
    if not s or len(s) > 253 or "." not in s:
        return None
    labels = s.split(".")
    if any(len(lbl) > 63 or not HOST_LABEL_RE.match(lbl) for lbl in labels):
        return None
    if labels[-1].isdigit():
        return None
    if domain is not None and not is_in_scope_host(s, domain):
        return None
    return s


def is_in_scope_host(host: Optional[str], domain: str) -> bool:
    if not host:
        return False
    return host == domain or host.endswith("." + domain)


def has_template_marker(s: str) -> bool:
    return any(m in s for m in ("${", "{{", "}}", "<%", "%>", "<", ">", "\\", "\n", "\r", "\t", "*", "|", "^"))


def clean_candidate(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = html.unescape(raw).strip().strip("\"'`").strip()
    if not s:
        return ""
    # Remove common trailing punctuation from free-text/regex extraction.
    while s and s[-1] in ".,;:!?":
        if s[-1] == "?" and "?" in s[:-1]:
            break
        s = s[:-1]
    for opening, closing in (("(", ")"), ("[", "]"), ("{", "}")):
        while s.endswith(closing) and s.count(opening) < s.count(closing):
            s = s[:-1]
    return s.strip()


def normalize_url(raw: Any, base: Optional[str] = None, domain: Optional[str] = None,
                  allow_any_relative: bool = False) -> Optional[str]:
    """Resolve and normalize an http(s) URL; enforce domain scope if provided."""
    s = clean_candidate(raw)
    if not s or len(s) > 4096:
        return None
    low = s.lower()
    if low.startswith(MIME_EXCLUDE_PREFIXES) or low.startswith("#"):
        return None
    if has_template_marker(s):
        return None
    if " " in s or "\x00" in s:
        return None
    if s.startswith("//"):
        if base:
            try:
                bscheme = urlsplit(base).scheme or "https"
            except ValueError:
                bscheme = "https"
        else:
            bscheme = "https"
        s = bscheme + ":" + s
    elif s.startswith("/"):
        if not base:
            return None
        s = urljoin(base, s)
    elif s.startswith("?") or s.startswith("./") or s.startswith("../"):
        if not base:
            return None
        s = urljoin(base, s)
    elif "://" not in s:
        if not base:
            return None
        # Relative reference in HTML/CSS or code context.
        if not allow_any_relative:
            if "/" not in s and not BARE_FILE_RE.match(s):
                return None
        s = urljoin(base, s)
    try:
        parts = urlsplit(s)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".").lower()
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii").lower()
        except Exception:
            return None
    if domain is not None and not is_in_scope_host(host, domain):
        return None
    labels = host.split(".")
    if any(not lbl or len(lbl) > 63 or not HOST_LABEL_RE.match(lbl) for lbl in labels):
        return None
    if labels[-1].isdigit():
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    netloc = host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    # Resolve dot-segments without collapsing intentional double slashes.
    if "/./" in path or "/../" in path or path.endswith("/.") or path.endswith("/.."):
        trailing = path.endswith("/")
        resolved = posixpath.normpath(path)
        if not resolved.startswith("/"):
            resolved = "/" + resolved
        path = resolved + ("/" if trailing and resolved != "/" else "")
    query = parts.query
    if query:
        query = query.strip()
    url = urlunsplit((scheme, netloc, path, query, ""))
    return url


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def url_path(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def url_origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def url_endpoint(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"


def path_extension(path: str) -> str:
    last = path.rsplit("/", 1)[-1]
    if "." not in last or last.startswith(".") and last.count(".") == 1:
        return ""
    ext = last.rsplit(".", 1)[-1].lower()
    if re.match(r"^[a-z0-9]{1,12}$", ext):
        return ext
    return ""


def is_fetchable_url(url: str) -> bool:
    ext = path_extension(url_path(url))
    if not ext:
        return True
    return ext in TEXT_EXTENSIONS


def is_api_like(url: str) -> bool:
    p = urlsplit(url)
    if API_PATH_RE.search(p.path or ""):
        return True
    qkeys = {k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True)}
    return bool(qkeys & API_QUERY_HINTS)


def is_js_url(url: str) -> bool:
    return path_extension(url_path(url)) in JS_EXTENSIONS


def is_file_like(url: str) -> bool:
    ext = path_extension(url_path(url))
    return ext in FILE_EXTENSIONS and ext not in PAGE_EXTENSIONS


def guess_registrable_domain(domain: str) -> str:
    labels = domain.split(".")
    if len(labels) <= 2:
        return domain
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def host_useful_name(host: str) -> str:
    return host.split(".", 1)[0]


def host_crawl_priority(url: str) -> int:
    lower = url.lower()
    ext = path_extension(url_path(url))
    if ext in {"js", "mjs", "cjs", "map", "json"} or is_api_like(url) or "swagger" in lower or "openapi" in lower or "graphql" in lower:
        return 2
    if any(k in lower for k in ("robots.txt", "sitemap", ".well-known", ".env", "config", "backup")):
        return 1
    return 3


def sanitize_text(value: Any, limit: int = 2000) -> str:
    s = str(value or "")
    return s[:limit]


# ---------------------------------------------------------------------------
# Link / hostname extraction
# ---------------------------------------------------------------------------

_JS_ESCAPE_MAP = {
    "2f": "/", "2F": "/", "3a": ":", "3A": ":", "3f": "?", "3F": "?",
    "3d": "=", "3D": "=", "26": "&", "2e": ".", "2E": ".", "2d": "-", "2D": "-",
    "5f": "_", "5F": "_", "25": "%", "25".lower(): "%", "40": "@", "23": "#",
    "3c": "<", "3C": "<", "3e": ">", "3E": ">", "22": '"', "27": "'",
}
_JS_ESC_RE = re.compile(r"\\u00([0-9a-fA-F]{2})|\\x([0-9a-fA-F]{2})")


def deescape_js(text: str) -> str:
    s = text.replace("\\/", "/")
    def repl(m: re.Match) -> str:
        code = (m.group(1) or m.group(2) or "").lower()
        return _JS_ESCAPE_MAP.get(code, m.group(0))
    return _JS_ESC_RE.sub(repl, s)


URL_ATTRS = {
    "href", "src", "action", "formaction", "poster", "cite", "data", "background",
    "longdesc", "manifest", "codebase", "profile", "usemap", "icon", "archive",
    "imagesrcset", "srcset", "ping", "itemtype",
}
DATA_ATTR_HINTS = ("url", "uri", "src", "href", "endpoint", "api", "path", "link", "action", "target", "image", "file", "asset")
META_URL_PROPS = {
    "og:url", "og:image", "og:image:url", "og:image:secure_url", "og:video", "og:video:url",
    "og:audio", "twitter:image", "twitter:image:src", "twitter:url", "al:ios:url",
    "al:android:url", "al:web:url",
}


class _HTMLCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.attrs: list[tuple[str, str, str]] = []
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.comments: list[str] = []
        self.base_href: Optional[str] = None
        self._stack: list[str] = []
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        for k, v in attrs:
            if v is None:
                continue
            k = k.lower()
            if k == "srcdoc" and tag == "iframe":
                self._srcdoc = getattr(self, "_srcdoc", [])
                self._srcdoc.append(v)
                continue
            if tag == "base" and k == "href" and self.base_href is None and v.strip():
                self.base_href = v.strip()
            self.attrs.append((tag, k, v))
        if tag in ("script", "style"):
            # Capture script/style content until the matching end tag.
            self._stack.append(tag)
            self._buf = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() in ("script", "style") and self._stack and self._stack[-1] == tag.lower():
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style") and self._stack and self._stack[-1] == tag:
            data = "".join(self._buf)
            if tag == "script":
                self.scripts.append(data)
            else:
                self.styles.append(data)
            self._stack.pop()
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._stack and self._stack[-1] in ("script", "style"):
            self._buf.append(data)
        else:
            # Plain text may contain URLs; comments are handled separately too.
            pass

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


_FULL_URL_RE = re.compile(r"https?://[^\s\"'<>`{}|\\^]+", re.I)
_PROTO_REL_RE = re.compile(
    r"(?<![:/A-Za-z0-9_])//([A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)+)(?::\d{1,5})?"
    r"(?:/[^\s\"'<>`{}|\\^]*)?", re.I,
)
_QUOTED_RE = re.compile(
    r'"([^"\\\r\n]{1,2048})"|\'([^\'\\\r\n]{1,2048})\'|`([^`\\\r\n]{1,2048})`'
)
_CSS_URL_RE = re.compile(
    r"url\(\s*(?:\"([^\"]+)\"|'([^']+)'|([^)'\"\s]+))\s*\)", re.I,
)
_CSS_IMPORT_RE = re.compile(
    r"@import\s+(?:url\(\s*)?[\"']([^\"']+)[\"']", re.I,
)
MIME_LIKE_RE = re.compile(
    r"^(?:text/(?:html|plain|css|javascript|ecmascript|csv|xml|calendar|markdown)|"
    r"application/(?:json|ld\+json|xml|javascript|ecmascript|pdf|zip|gzip|x-www-form-urlencoded|"
    r"octet-stream|graphql|yaml|x-yaml|xhtml\+xml|rss\+xml|atom\+xml|protobuf|wasm|"
    r"vnd\.[a-z0-9.+-]+|[a-z0-9.+-]*\+json|[a-z0-9.+-]*\+xml)|"
    r"image/(?:png|jpe?g|gif|webp|svg\+xml|bmp|ico|x-icon|tiff?|avif|heic)|"
    r"font/(?:woff2?|ttf|otf|eot|collection)|"
    r"audio/[a-z0-9.+-]+|video/[a-z0-9.+-]+|multipart/[a-z0-9.+-]+|"
    r"message/[a-z0-9.+-]+|model/[a-z0-9.+-]+)(?:\s*;.*)?$", re.I,
)


def extract_hosts(text: str, domain: str, limit: int = 5000) -> list[str]:
    """Extract only in-scope hostnames (including wildcard-stripped names)."""
    if not text:
        return []
    s = text.replace("\\/", "/").lower()
    dom = re.escape(domain)
    # Left boundary allows start or non-hostname char. Lookahead rejects
    # lookalikes such as dell.com.evil.com while allowing trailing punctuation.
    pat = re.compile(
        r"(?<![a-z0-9_.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+" + dom +
        r"(?![a-z0-9_-])(?!\.[a-z0-9])"
    )
    out: list[str] = []
    seen: set[str] = set()
    for m in pat.finditer(s):
        h = m.group(0).strip(".")
        if h in seen:
            continue
        h2 = normalize_host(h, domain)
        if h2 and is_in_scope_host(h2, domain):
            seen.add(h)
            seen.add(h2)
            out.append(h2)
            if len(out) >= limit:
                break
    return out


def _add_candidate(out: list[str], seen: set[str], raw: Any, base: Optional[str],
                   domain: str, max_links: int, allow_any_relative: bool = False,
                   force_base: bool = False) -> None:
    if len(out) >= max_links or not isinstance(raw, str):
        return
    s = clean_candidate(raw)
    if not s or len(s) > 4096:
        return
    low = s.lower()
    if low.startswith(MIME_EXCLUDE_PREFIXES) or low.startswith("#"):
        return
    if has_template_marker(s) or " " in s:
        return
    url = normalize_url(s, base=base, domain=domain, allow_any_relative=allow_any_relative or force_base)
    if not url or url in seen:
        return
    seen.add(url)
    out.append(url)


def _extract_css(text: str, out: list[str], seen: set[str], base: str, domain: str, max_links: int) -> None:
    for m in _CSS_URL_RE.finditer(text):
        val = m.group(1) or m.group(2) or m.group(3)
        if val:
            _add_candidate(out, seen, val, base, domain, max_links, allow_any_relative=True, force_base=True)
    for m in _CSS_IMPORT_RE.finditer(text):
        _add_candidate(out, seen, m.group(1), base, domain, max_links, allow_any_relative=True, force_base=True)


def _extract_code(text: str, out: list[str], seen: set[str], base_url: str,
                  domain: str, max_links: int, is_css: bool = False) -> None:
    """Extract URLs from JS/JSON/XML/text/HTML source using observed strings only."""
    if len(out) >= max_links or not text:
        return
    try:
        origin_root = url_origin(base_url) + "/"
    except Exception:
        return
    decoded = deescape_js(html.unescape(text))
    # 1) Absolute URLs.
    for m in _FULL_URL_RE.finditer(decoded):
        _add_candidate(out, seen, m.group(0), None, domain, max_links)
        if len(out) >= max_links:
            return
    # 2) Protocol-relative URLs (use the referring URL's scheme).
    bscheme = urlsplit(base_url).scheme or "https"
    for m in _PROTO_REL_RE.finditer(decoded):
        _add_candidate(out, seen, bscheme + ":" + m.group(0), None, domain, max_links)
        if len(out) >= max_links:
            return
    if is_css:
        _extract_css(decoded, out, seen, base_url, domain, max_links)
        if len(out) >= max_links:
            return
    # 2b) Source map / sourceURL directives (often unquoted in JS comments).
    for m in re.finditer(r"(?:sourceMappingURL|sourceURL)\s*=\s*([^\s'\"*]+)", decoded, re.I):
        _add_candidate(out, seen, m.group(1), base_url, domain, max_links, allow_any_relative=True, force_base=True)
        if len(out) >= max_links:
            return
    # 3) Quoted strings: absolute URLs, root-relative, ./ ../, query refs,
    #    observed API-like bare paths, and observed bare file references.
    for m in _QUOTED_RE.finditer(decoded):
        if len(out) >= max_links:
            break
        raw = m.group(1) or m.group(2) or m.group(3)
        if not raw:
            continue
        s = raw.strip()
        if not s or len(s) > 2048:
            continue
        low = s.lower()
        if low.startswith(MIME_EXCLUDE_PREFIXES) or low.startswith("#") or has_template_marker(s):
            continue
        if " " in s or "\n" in s or "\r" in s or "\t" in s:
            continue
        if MIME_LIKE_RE.match(s):
            continue
        if low.startswith(("http://", "https://")):
            _add_candidate(out, seen, s, None, domain, max_links)
        elif s.startswith("//"):
            # Avoid treating JS line comments or "// text" as URLs.
            if re.match(r"^//[A-Za-z0-9_][A-Za-z0-9_.-]*\.[A-Za-z]{2,}", s):
                _add_candidate(out, seen, bscheme + ":" + s, None, domain, max_links)
        elif s.startswith("/"):
            if len(s) > 1 and not s.startswith("/*"):
                _add_candidate(out, seen, s, origin_root, domain, max_links, force_base=True)
        elif s.startswith("./") or s.startswith("../"):
            _add_candidate(out, seen, s, base_url, domain, max_links, force_base=True)
        else:
            # Bare relative/file reference, resolved against the observed file URL.
            # MIME-like strings are rejected above.
            path_part = s.split("?", 1)[0]
            if "/" in path_part and not path_part.startswith("//"):
                first = path_part.split("/", 1)[0].lower()
                if first in BARE_PATH_PREFIXES and not path_part.endswith("/"):
                    _add_candidate(out, seen, s, base_url, domain, max_links, force_base=True)
            elif BARE_FILE_RE.match(s):
                _add_candidate(out, seen, s, base_url, domain, max_links, force_base=True)


def _srcset_urls(value: str) -> list[str]:
    urls: list[str] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if part.lower().startswith("data:"):
            continue
        urls.append(part.split()[0])
    return urls


def _extract_from_html(text: str, out: list[str], seen: set[str], base_url: str,
                       domain: str, max_links: int) -> None:
    if len(out) >= max_links:
        return
    parser = _HTMLCollector()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    html_base = base_url
    if parser.base_href:
        try:
            cand = urljoin(base_url, parser.base_href.strip())
            if is_in_scope_host(url_host(cand), domain):
                html_base = normalize_url(cand, base=base_url, domain=domain) or base_url
        except Exception:
            pass
    for tag, attr, value in parser.attrs:
        if len(out) >= max_links:
            break
        val = value.strip()
        if not val:
            continue
        if attr in ("srcset", "imagesrcset"):
            for u in _srcset_urls(val):
                _add_candidate(out, seen, u, html_base, domain, max_links, allow_any_relative=True, force_base=True)
        elif attr == "style":
            decoded = deescape_js(html.unescape(val))
            _extract_css(decoded, out, seen, html_base, domain, max_links)
        elif attr == "ping":
            for u in val.split():
                _add_candidate(out, seen, u, html_base, domain, max_links, allow_any_relative=True, force_base=True)
        elif tag == "meta" and attr == "content":
            # Meta refresh and known URL-bearing OpenGraph/Twitter tags.
            meta_name = ""
            http_equiv = ""
            for t2, k2, v2 in parser.attrs:
                if t2 == tag:
                    if k2 == "property" or k2 == "name":
                        meta_name = v2.strip().lower()
                    elif k2 == "http-equiv":
                        http_equiv = v2.strip().lower()
            if http_equiv == "refresh":
                mm = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", val, re.I)
                if mm:
                    _add_candidate(out, seen, mm.group(1), html_base, domain, max_links, allow_any_relative=True, force_base=True)
            elif meta_name in META_URL_PROPS:
                _add_candidate(out, seen, val, html_base, domain, max_links, allow_any_relative=True, force_base=True)
        elif attr in URL_ATTRS:
            if tag == "base" and attr == "href":
                continue
            _add_candidate(out, seen, val, html_base, domain, max_links, allow_any_relative=True, force_base=True)
        elif attr.startswith("data-") and any(h in attr for h in DATA_ATTR_HINTS):
            if "/" in val or val.startswith(("http", "//", "./", "../", "?")):
                _add_candidate(out, seen, val, html_base, domain, max_links, allow_any_relative=True, force_base=True)
        elif attr.startswith("on"):
            _extract_code(val, out, seen, html_base, domain, max_links, is_css=False)
    # Embedded scripts/styles are extracted as code with the HTML base URL as base.
    for script in parser.scripts:
        _extract_code(script, out, seen, html_base, domain, max_links, is_css=False)
        if len(out) >= max_links:
            break
    for style in parser.styles:
        if len(out) >= max_links:
            break
        _extract_css(deescape_js(html.unescape(style)), out, seen, html_base, domain, max_links)
        _extract_code(style, out, seen, html_base, domain, max_links, is_css=True)
    # Comments may contain archived/endpoint references.
    for comment in parser.comments[:200]:
        if len(out) >= max_links:
            break
        _extract_code(comment, out, seen, html_base, domain, max_links, is_css=False)
    # Nested srcdoc fragments.
    for srcdoc in getattr(parser, "_srcdoc", [])[:10]:
        if len(out) >= max_links:
            break
        _extract_from_html(srcdoc, out, seen, html_base, domain, max_links)


def _extract_sourcemap(text: str, out: list[str], seen: set[str], base_url: str,
                       domain: str, max_links: int) -> bool:
    """Extract observed strings from sourcesContent in a source map."""
    if len(out) >= max_links:
        return True
    stripped = text.lstrip()
    if not (stripped.startswith("{") or stripped.startswith("[")):
        return False
    if '"sourcesContent"' not in text and '"mappings"' not in text:
        return False
    try:
        data = json.loads(text)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    contents = data.get("sourcesContent")
    if not isinstance(contents, list):
        return False
    for content in contents:
        if len(out) >= max_links:
            break
        if isinstance(content, str) and content:
            _extract_code(content, out, seen, base_url, domain, max_links)
    return True


def detect_html(content_type: str, url: str, text: str) -> bool:
    ct = (content_type or "").lower()
    if "html" in ct or "xhtml" in ct:
        return True
    ext = path_extension(url_path(url))
    if ext in {"html", "htm", "shtml", "xhtml", "php", "asp", "aspx", "jsp"} and ("html" in ct or "xml" in ct or not ct):
        return True
    head = text[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<head" in head[:300] or "<body" in head[:300]


def detect_css(content_type: str, url: str) -> bool:
    ct = (content_type or "").lower()
    return "css" in ct or path_extension(url_path(url)) == "css"


def extract_urls_from_content(text: str, content_type: str, base_url: str, domain: str,
                              max_links: int = 4000) -> list[str]:
    """Return normalized in-scope URLs observed in a fetched document."""
    if not text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    # Source maps get a dedicated pass for embedded original source text.
    if path_extension(url_path(base_url)) == "map" or '"sourcesContent"' in text:
        try:
            _extract_sourcemap(text, out, seen, base_url, domain, max_links)
        except Exception:
            pass
    if detect_html(content_type, base_url, text):
        _extract_from_html(text, out, seen, base_url, domain, max_links)
    elif detect_css(content_type, base_url):
        decoded = deescape_js(html.unescape(text))
        _extract_css(decoded, out, seen, base_url, domain, max_links)
        if len(out) < max_links:
            _extract_code(text, out, seen, base_url, domain, max_links, is_css=True)
    else:
        _extract_code(text, out, seen, base_url, domain, max_links)
    return out[:max_links]


# ---------------------------------------------------------------------------
# Data types, configuration and live output store
# ---------------------------------------------------------------------------

class SourceFailure(Exception):
    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class HttpResult:
    status: int = 0
    url: str = ""
    final_url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content_type: str = ""
    size: int = 0
    truncated: bool = False
    error: str = ""
    elapsed: float = 0.0
    body: bytes = b""


@dataclass
class Config:
    domain: str
    seed_file: Optional[str]
    output_dir: Path
    max_rounds: int = 500
    max_fetches: int = 15000
    max_urls_per_round: int = 200
    max_depth: int = 8
    max_links_per_page: int = 4000
    concurrency: int = 20
    per_host_concurrency: int = 2
    host_delay: float = 0.2
    timeout: float = 20.0
    source_timeout: float = 45.0
    source_concurrency: int = 5
    max_body_bytes: int = 3_000_000
    max_source_bytes: int = 30_000_000
    source_limit: int = 20000
    certspotter_pages: int = 5
    cyberatlas_pages: int = 8
    archive_limit: int = 3000
    arquivo_limit: int = 2000
    cc_indexes: int = 2
    cc_limit: int = 2000
    urlscan_results: int = 40
    time_limit: float = 0.0
    resume: bool = False
    rerun_sources: bool = False
    no_crawl: bool = False
    no_sources: bool = False
    no_wayback: bool = False
    no_commoncrawl: bool = False
    no_arquivo: bool = False
    no_kaeferjaeger: bool = False
    kaeferjaeger_providers: str = "amazon,digitalocean,google,microsoft,oracle"
    kaeferjaeger_max_bytes: int = 0
    only_sources: str = ""
    user_agent: str = DEFAULT_USER_AGENT
    verbose: bool = False
    quiet: bool = False
    env_file: Optional[str] = None


class Store:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.out = cfg.output_dir
        self.out.mkdir(parents=True, exist_ok=True)
        self.files: dict[str, Any] = {}
        self.hosts: set[str] = set()
        self.urls: set[str] = set()
        self.endpoints: set[str] = set()
        self.api_endpoints: set[str] = set()
        self.js_files: set[str] = set()
        self.files_set: set[str] = set()
        self.live_urls: set[str] = set()
        self.fetched: set[str] = set()
        self.status_map: dict[str, tuple[int, str]] = {}
        self.total_new_hosts = 0
        self.total_new_urls = 0
        self.findings_count = 0
        self._resuming = False
        if cfg.resume:
            # Resume if any generated data exists; otherwise treat as fresh.
            self._resuming = any((self.out / name).exists() for name in GENERATED_FILES)
        if self._resuming:
            self._load_existing()
            self._open_all(tsv_headers=True)
        else:
            for name in GENERATED_FILES:
                p = self.out / name
                try:
                    if p.is_file():
                        p.unlink()
                except OSError:
                    pass
            self._open_all(tsv_headers=True)

    def _load_existing(self) -> None:
        def read_lines(name: str) -> list[str]:
            p = self.out / name
            if not p.exists():
                return []
            try:
                return [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            except OSError:
                return []
        self.hosts = set(read_lines("subdomains.txt"))
        self.urls = set(read_lines("urls.txt"))
        self.endpoints = set(read_lines("endpoints.txt"))
        self.api_endpoints = set(read_lines("api_endpoints.txt"))
        self.js_files = set(read_lines("js_files.txt"))
        self.files_set = set(read_lines("files.txt"))
        self.live_urls = set(read_lines("live_urls.txt"))
        p = self.out / "findings.jsonl"
        if p.exists():
            try:
                self.findings_count = sum(1 for ln in p.open("r", encoding="utf-8", errors="replace") if ln.strip())
            except OSError:
                pass
        p = self.out / "http_status.tsv"
        if p.exists():
            try:
                with p.open("r", encoding="utf-8", errors="replace") as fh:
                    for lineno, ln in enumerate(fh):
                        ln = ln.rstrip("\n")
                        if not ln:
                            continue
                        cols = ln.split("\t")
                        if lineno == 0 and cols and cols[0] == "url":
                            continue
                        if not cols or not cols[0]:
                            continue
                        url = cols[0]
                        status = 0
                        if len(cols) > 1:
                            try:
                                status = int(cols[1])
                            except ValueError:
                                status = 0
                        ct = cols[2] if len(cols) > 2 else ""
                        self.status_map[url] = (status, ct)
                        self.fetched.add(url)
            except OSError:
                pass

    def _open_all(self, tsv_headers: bool = True) -> None:
        for name in GENERATED_FILES:
            if name in ("summary.json", "summary.txt", "state.json", "run.log", "dorks.txt", "manual_portals.txt", "portals.md"):
                continue
            self.files[name] = (self.out / name).open("a", encoding="utf-8", buffering=1)
        if tsv_headers:
            for name, header in (
                ("http_status.tsv", "url\tstatus\tcontent_type\tbytes\tfinal_url\telapsed_ms\tsource"),
                ("sources_status.tsv", "source\tstatus\tfound_hosts\tfound_urls\tnew_hosts\tnew_urls\telapsed_s\tnote"),
            ):
                fh = self.files[name]
                try:
                    if fh.tell() == 0:
                        fh.write(header + "\n")
                        fh.flush()
                except OSError:
                    pass

    def _write(self, name: str, line: str) -> None:
        fh = self.files.get(name)
        if fh is None or fh.closed:
            return
        fh.write(line + "\n")
        fh.flush()

    def add_host(self, host: str, source: str, parent: Optional[str] = None) -> bool:
        if host in self.hosts:
            return False
        self.hosts.add(host)
        self.total_new_hosts += 1
        self._write("subdomains.txt", host)
        self._write_finding("host", host, source, parent)
        return True

    def add_url(self, url: str, source: str, parent: Optional[str] = None) -> bool:
        if url in self.urls:
            return False
        self.urls.add(url)
        self.total_new_urls += 1
        self._write("urls.txt", url)
        endpoint = url_endpoint(url)
        path = url_path(url)
        if path not in ("", "/") and endpoint not in self.endpoints:
            self.endpoints.add(endpoint)
            self._write("endpoints.txt", endpoint)
        if is_api_like(url) and endpoint not in self.api_endpoints:
            self.api_endpoints.add(endpoint)
            self._write("api_endpoints.txt", endpoint)
        if is_js_url(url) and url not in self.js_files:
            self.js_files.add(url)
            self._write("js_files.txt", url)
        if is_file_like(url) and url not in self.files_set:
            self.files_set.add(url)
            self._write("files.txt", url)
        self._write_finding("url", url, source, parent)
        return True

    def mark_js_url(self, url: str) -> None:
        if url not in self.js_files:
            self.js_files.add(url)
            self._write("js_files.txt", url)

    def add_live_url(self, url: str) -> None:
        if url not in self.live_urls:
            self.live_urls.add(url)
            self._write("live_urls.txt", url)

    def _write_finding(self, kind: str, value: str, source: str, parent: Optional[str]) -> None:
        self.findings_count += 1
        rec = {
            "time": utcnow(), "kind": kind, "value": value, "source": source,
            "parent": parent,
        }
        self._write("findings.jsonl", json.dumps(rec, ensure_ascii=False, separators=(",", ":")))

    def record_http(self, url: str, status: int, content_type: str, size: int,
                    final_url: str, elapsed_ms: int, source: str) -> None:
        self.status_map[url] = (status, content_type)
        self.fetched.add(url)
        safe_final = final_url if final_url else url
        self._write(
            "http_status.tsv",
            "\t".join([url, str(status), (content_type or "").replace("\t", " "), str(size),
                       safe_final, str(elapsed_ms), source or ""]),
        )

    def record_source(self, source: str, status: str, found_hosts: int, found_urls: int,
                      new_hosts: int, new_urls: int, elapsed: float, note: str) -> None:
        self._write(
            "sources_status.tsv",
            "\t".join([source, status, str(found_hosts), str(found_urls), str(new_hosts),
                       str(new_urls), f"{elapsed:.2f}", (note or "").replace("\t", " ").replace("\n", " ")[:500]]),
        )

    def counts(self) -> dict[str, int]:
        return {
            "subdomains": len(self.hosts),
            "urls": len(self.urls),
            "endpoints": len(self.endpoints),
            "api_endpoints": len(self.api_endpoints),
            "js_files": len(self.js_files),
            "files": len(self.files_set),
            "live_urls": len(self.live_urls),
            "fetched_unique": len(self.fetched),
            "findings": self.findings_count,
        }

    def status_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for status, _ in self.status_map.values():
            counts[str(status)] += 1
        return dict(sorted(counts.items(), key=lambda kv: kv[0]))

    def close(self) -> None:
        for fh in self.files.values():
            try:
                fh.flush()
                fh.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Passive source connectors (keyless)
# ---------------------------------------------------------------------------

def _http_fail(r: HttpResult, what: str = "") -> None:
    prefix = f"{what}: " if what else ""
    detail = f"HTTP {r.status}" if r.status else (r.error or "request failed")
    tail = r.text[:120].replace("\n", " ").strip() if r.text else ""
    if r.status == 429:
        raise SourceFailure("rate_limited", prefix + detail + (f" - {tail}" if tail else ""))
    raise SourceFailure("error", prefix + detail + (f" - {tail}" if tail else ""))


def _json_parse(r: HttpResult) -> Any:
    txt = (r.text or "").lstrip("\ufeff").strip()
    if not txt:
        raise ValueError("empty response")
    return json.loads(txt)


def _iter_json_strings(obj: Any, depth: int = 0) -> Iterable[str]:
    if depth > 12:
        return
    if isinstance(obj, str):
        if len(obj) <= 4096:
            yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_json_strings(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_json_strings(v, depth + 1)


def emit_from_json_generic(df: "DeepFind", obj: Any, source: str, limit: Optional[int] = None) -> None:
    """Best-effort extraction from paid/optional JSON APIs with varying schemas."""
    lim = limit or df.cfg.source_limit
    count = 0
    seen: set[str] = set()
    for s in _iter_json_strings(obj):
        if count >= lim:
            break
        if not s or " " in s:
            continue
        low = s.lower()
        if low.startswith(("http://", "https://")):
            if s in seen:
                continue
            seen.add(s)
            if df.emit_url(s, source):
                count += 1
            continue
        # Exact hostname-like strings (accept wildcard prefix).
        cand = s.strip().strip(".")
        if "." in cand and len(cand) <= 253 and cand.lower().endswith(df.domain):
            h = normalize_host(cand, df.domain)
            if h and h not in seen:
                seen.add(h)
                df.emit_host(h, source)
                count += 1


async def src_crtsh(df: "DeepFind") -> str:
    r = await df.source_get(
        "https://crt.sh/",
        params={"q": f"%.{df.domain}", "output": "json"},
        headers={"Accept": "application/json"},
        timeout=max(df.cfg.source_timeout, 75.0), retries=2,
    )
    if r.status != 200:
        _http_fail(r)
    try:
        data = _json_parse(r)
    except Exception as exc:
        raise SourceFailure("error", f"invalid JSON: {exc}")
    if not isinstance(data, list):
        raise SourceFailure("error", "unexpected JSON shape")
    emitted = 0
    for row in data:
        if not isinstance(row, dict):
            continue
        for key in ("name_value", "common_name"):
            val = row.get(key)
            if not val:
                continue
            for name in str(val).replace(",", "\n").split():
                h = normalize_host(name, df.domain)
                if h:
                    df.emit_host(h, "crt.sh")
                    emitted += 1
                    if emitted >= df.cfg.source_limit:
                        return f"{len(data)} cert rows (source limit reached)"
    return f"{len(data)} certificate rows"


async def src_certspotter(df: "DeepFind") -> str:
    base = "https://api.certspotter.com/v1/issuances"
    url: Optional[str] = base
    params: Optional[dict[str, Any]] = {
        "domain": df.domain, "include_subdomains": "true", "expand": "dns_names",
    }
    pages = 0
    rows = 0
    emitted = 0
    note = ""
    max_pages = max(1, df.cfg.certspotter_pages)
    while url and pages < max_pages:
        r = await df.source_get(url, params=params, headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1)
        if r.status == 429:
            if pages == 0:
                _http_fail(r)
            note = "partial: rate limited"
            break
        if r.status != 200:
            if pages == 0:
                _http_fail(r)
            note = f"partial: HTTP {r.status}"
            break
        try:
            data = _json_parse(r)
        except Exception as exc:
            if pages == 0:
                raise SourceFailure("error", f"invalid JSON: {exc}")
            note = "partial: invalid JSON"
            break
        if not isinstance(data, list):
            if pages == 0:
                raise SourceFailure("error", "unexpected JSON shape")
            break
        pages += 1
        rows += len(data)
        for item in data:
            if not isinstance(item, dict):
                continue
            names = item.get("dns_names") or []
            if isinstance(names, str):
                names = [names]
            for name in names:
                h = normalize_host(name, df.domain)
                if h:
                    df.emit_host(h, "certspotter")
                    emitted += 1
                    if emitted >= df.cfg.source_limit:
                        return f"{rows} cert rows across {pages} page(s) (source limit reached)"
        link = r.headers.get("link", "")
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        if not m or not data:
            break
        url = urljoin(base, m.group(1))
        params = None
    return f"{rows} cert rows across {pages} page(s)" + (f" ({note})" if note else "")


async def src_crtname(df: "DeepFind") -> str:
    apex = guess_registrable_domain(df.domain)
    r = await df.source_get(
        "https://crt.name/v1/search",
        params={"apex": apex, "format": "json"},
        headers={"Accept": "application/json, text/plain, */*"},
        timeout=max(df.cfg.source_timeout, 60.0), retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    names: list[str] = []
    txt = (r.text or "").strip()
    if not txt:
        return "0 entries"
    parsed = False
    try:
        data = _json_parse(r)
        parsed = True
        if isinstance(data, list):
            for item in data:
                if isinstance(item, str):
                    names.append(item)
                elif isinstance(item, dict):
                    for k in ("sub", "subdomain", "host", "domain", "name"):
                        if item.get(k):
                            names.append(str(item[k]))
                            break
        elif isinstance(data, dict):
            for k in ("subdomains", "results", "data"):
                vals = data.get(k)
                if isinstance(vals, list):
                    for item in vals:
                        if isinstance(item, str):
                            names.append(item)
                        elif isinstance(item, dict):
                            names.append(str(item.get("sub") or item.get("host") or item.get("subdomain") or ""))
                    break
    except Exception:
        parsed = False
    if not parsed:
        for line in txt.splitlines():
            line = line.strip()
            if line:
                names.append(line.split()[0])
    emitted = 0
    for name in names:
        h = normalize_host(name, df.domain)
        if h:
            df.emit_host(h, "crt.name")
            emitted += 1
            if emitted >= df.cfg.source_limit:
                break
    return f"{len(names)} entries for apex {apex}"


async def src_dnsrift(df: "DeepFind") -> str:
    headers = {"Accept": "application/json"}
    key = df.get_key("DNSRIFT_API_KEY")
    if key:
        headers["X-API-Key"] = key
    r = await df.source_get("https://api.dnsrift.net/subdomain-lookup", params={"domain": df.domain}, headers=headers, timeout=max(df.cfg.source_timeout, 60.0), retries=1)
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    subs = data.get("subdomains", []) if isinstance(data, dict) else data
    if not isinstance(subs, list):
        raise SourceFailure("error", "unexpected JSON shape")
    emitted = 0
    for item in subs:
        if isinstance(item, dict):
            name = item.get("subdomain") or item.get("host") or item.get("name") or ""
        else:
            name = str(item)
        if not name:
            continue
        h = normalize_host(name, df.domain)
        if not h and "." not in name:
            h = normalize_host(f"{name}.{df.domain}", df.domain)
        if h:
            df.emit_host(h, "dnsrift")
            emitted += 1
            if emitted >= df.cfg.source_limit:
                break
    return f"{len(subs)} subdomains"


async def src_subdomain_center(df: "DeepFind") -> str:
    r = await df.source_get("https://api.subdomain.center/", params={"domain": df.domain}, headers={"Accept": "application/json"}, timeout=max(df.cfg.source_timeout, 60.0), retries=2)
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    if isinstance(data, dict):
        data = data.get("subdomains") or data.get("domains") or data.get("results") or []
    if not isinstance(data, list):
        raise SourceFailure("error", "unexpected JSON shape")
    emitted = 0
    for item in data:
        name = item if isinstance(item, str) else (item.get("host") or item.get("subdomain") or "") if isinstance(item, dict) else ""
        h = normalize_host(name, df.domain)
        if h:
            df.emit_host(h, "subdomain.center")
            emitted += 1
            if emitted >= df.cfg.source_limit:
                break
    return f"{len(data)} subdomains"


async def src_cyberatlas(df: "DeepFind") -> str:
    headers = {"Accept": "application/json"}
    key = df.get_key("CYBERATLAS_API_KEY")
    if key:
        headers["X-API-Key"] = key
    cursor: Optional[str] = None
    pages = 0
    total_seen = 0
    emitted = 0
    max_pages = max(1, df.cfg.cyberatlas_pages)
    while pages < max_pages:
        params: dict[str, Any] = {"pattern": f"*.{df.domain}", "per_page": 1000}
        if cursor:
            params["cursor"] = cursor
        r = await df.source_get("https://cyberatlas.ai/v1/domains/search", params=params, headers=headers, timeout=max(df.cfg.source_timeout, 60.0), retries=1)
        if r.status == 429:
            if pages == 0:
                _http_fail(r)
            break
        if r.status != 200:
            if pages == 0:
                _http_fail(r)
            break
        data = _json_parse(r)
        if not isinstance(data, dict):
            if pages == 0:
                raise SourceFailure("error", "unexpected JSON shape")
            break
        pages += 1
        doms = data.get("domains") or []
        if not isinstance(doms, list):
            doms = []
        total_seen += len(doms)
        for item in doms:
            name = item if isinstance(item, str) else (item.get("domain") or item.get("host") or "") if isinstance(item, dict) else ""
            h = normalize_host(name, df.domain)
            if h:
                df.emit_host(h, "cyberatlas")
                emitted += 1
                if emitted >= df.cfg.source_limit:
                    return f"{total_seen} domains across {pages} page(s) (source limit reached)"
        nxt = data.get("next_cursor")
        if not data.get("has_more") or not nxt or nxt == cursor:
            break
        cursor = str(nxt)
    return f"{total_seen} domains across {pages} page(s)"


async def src_domainee(df: "DeepFind") -> str:
    r = await df.source_get(
        "https://api.domainee.dev/v1/tools/subdomain-finder",
        params={"domain": df.domain}, headers={"Accept": "application/json"},
        timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    subs: Any = []
    if isinstance(data, dict):
        d = data.get("data")
        if isinstance(d, dict):
            subs = d.get("subdomains") or []
        elif isinstance(d, list):
            subs = d
        subs = subs or data.get("subdomains") or []
    elif isinstance(data, list):
        subs = data
    if not isinstance(subs, list):
        raise SourceFailure("error", "unexpected JSON shape")
    emitted = 0
    for item in subs:
        name = item if isinstance(item, str) else (item.get("host") or item.get("subdomain") or "") if isinstance(item, dict) else ""
        h = normalize_host(name, df.domain)
        if h:
            df.emit_host(h, "domainee")
            emitted += 1
            if emitted >= df.cfg.source_limit:
                break
    return f"{len(subs)} subdomains"


async def src_hackertarget(df: "DeepFind") -> str:
    r = await df.source_get(
        "https://api.hackertarget.com/hostsearch/", params={"q": df.domain},
        headers={"Accept": "text/plain"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    text = r.text or ""
    if not text.strip():
        return "0 host records"
    if text.lower().startswith(("error", "api count exceeded", "no records")):
        if "exceeded" in text.lower() or "limit" in text.lower():
            raise SourceFailure("rate_limited", text[:160].strip())
        return text[:160].strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    emitted = 0
    for ln in lines:
        host = ln.split(",", 1)[0].strip()
        h = normalize_host(host, df.domain)
        if h:
            df.emit_host(h, "hackertarget")
            emitted += 1
    return f"{len(lines)} host records"


async def src_hackertarget_zone(df: "DeepFind") -> str:
    r = await df.source_get(
        "https://api.hackertarget.com/zonetransfer/", params={"q": df.domain},
        headers={"Accept": "text/plain"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    text = r.text or ""
    low = text.lower()
    if not text.strip():
        return "no AXFR data"
    if "failed" in low or "error" in low or "denied" in low or "not" in low and "transfer" in low:
        return "zone transfer unavailable: " + text[:120].replace("\n", " ").strip()
    if "exceeded" in low:
        raise SourceFailure("rate_limited", text[:160].strip())
    emitted = 0
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) < 4:
            continue
        # Standard zone line: owner [ttl] [class] type rdata
        rtype = parts[3].upper() if len(parts) > 3 else ""
        owners = [parts[0]]
        if rtype in ("CNAME", "NS", "PTR", "MX") and len(parts) >= 5:
            owners.append(parts[4].rstrip("."))
        for owner in owners:
            h = normalize_host(owner, df.domain)
            if h:
                df.emit_host(h, "hackertarget-axfr")
                emitted += 1
    return f"AXFR parsed ({emitted} in-scope names)"


async def src_rapiddns(df: "DeepFind") -> str:
    r = await df.source_get(
        f"https://rapiddns.io/subdomain/{df.domain}", params={"full": "1"},
        headers={"Accept": "text/html,application/xhtml+xml"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    hosts = extract_hosts(r.text, df.domain, limit=df.cfg.source_limit)
    for h in hosts:
        df.emit_host(h, "rapiddns")
    return f"{len(hosts)} hosts in HTML"


async def src_robtex(df: "DeepFind") -> str:
    r = await df.source_get(
        f"https://freeapi.robtex.com/pdns/forward/{df.domain}",
        headers={"Accept": "application/x-ndjson, application/json"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    lines = [ln.strip() for ln in (r.text or "").splitlines() if ln.strip().startswith("{")]
    emitted = 0
    records = 0
    for ln in lines:
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        records += 1
        for key in ("rrname", "rrdata"):
            val = str(obj.get(key) or "")
            for token in val.replace(",", " ").split():
                h = normalize_host(token, df.domain)
                if h:
                    df.emit_host(h, "robtex")
                    emitted += 1
                    if emitted >= df.cfg.source_limit:
                        return f"{records} PDNS records (source limit reached)"
    return f"{records} PDNS records"


async def src_wayback(df: "DeepFind") -> str:
    if df.cfg.no_wayback:
        raise SourceFailure("skipped", "disabled by --no-wayback")
    limit = max(1, min(df.cfg.archive_limit, df.cfg.source_limit))
    params = {
        "url": f"*.{df.domain}/*", "fl": "original,timestamp,statuscode,mimetype",
        "collapse": "urlkey", "filter": "statuscode:200", "limit": str(limit), "output": "json",
    }
    r = await df.source_get(
        "https://web.archive.org/cdx/search/cdx", params=params,
        headers={"Accept": "application/json"}, timeout=max(df.cfg.source_timeout, 60.0), retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    txt = (r.text or "").lstrip("\ufeff").strip()
    if not txt:
        return "0 archived URLs"
    rows: list[Any] = []
    if txt.startswith("["):
        try:
            data = json.loads(txt)
            if isinstance(data, list):
                rows = data[1:] if data and isinstance(data[0], list) else data
        except Exception as exc:
            raise SourceFailure("error", f"invalid CDX JSON: {exc}")
    elif txt.startswith("{"):
        for ln in txt.splitlines():
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and obj.get("url"):
                    rows.append([obj.get("url")])
            except Exception:
                continue
    else:
        raise SourceFailure("error", f"unexpected CDX response: {txt[:80]!r}")
    emitted = 0
    for row in rows:
        if not row:
            continue
        original = row[0] if isinstance(row, list) else row
        if not isinstance(original, str):
            continue
        if df.emit_url(original, "wayback"):
            emitted += 1
            if emitted >= limit:
                break
    return f"{len(rows)} archived rows (limit {limit})"


async def src_arquivo(df: "DeepFind") -> str:
    if df.cfg.no_arquivo:
        raise SourceFailure("skipped", "disabled by --no-arquivo")
    limit = max(1, min(df.cfg.arquivo_limit, df.cfg.source_limit))
    params = {
        "url": df.domain, "matchType": "domain", "output": "json",
        "fields": "url,timestamp,status", "filter": "status:200", "limit": str(limit),
    }
    r = await df.source_get(
        "https://arquivo.pt/wayback/cdx", params=params,
        headers={"Accept": "application/json"}, timeout=max(df.cfg.source_timeout, 60.0), retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    txt = (r.text or "").lstrip("\ufeff").strip()
    if not txt:
        return "0 archived URLs"
    rows: list[dict[str, Any]] = []
    if txt.startswith("["):
        try:
            data = json.loads(txt)
            if isinstance(data, list):
                rows = [x for x in data if isinstance(x, dict)]
        except Exception:
            rows = []
    else:
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    rows.append(obj)
            except Exception:
                continue
    emitted = 0
    for obj in rows:
        u = obj.get("url") or obj.get("original")
        if isinstance(u, str) and df.emit_url(u, "arquivo.pt"):
            emitted += 1
            if emitted >= limit:
                break
    return f"{len(rows)} archived rows (limit {limit})"


async def src_commoncrawl(df: "DeepFind") -> str:
    if df.cfg.no_commoncrawl:
        raise SourceFailure("skipped", "disabled by --no-commoncrawl")
    try:
        coll = await df.source_get(
            "https://index.commoncrawl.org/collinfo.json",
            headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1,
        )
        if coll.status != 200:
            _http_fail(coll)
        collections = _json_parse(coll)
        if not isinstance(collections, list):
            raise SourceFailure("error", "unexpected collinfo shape")
    except SourceFailure:
        raise
    except Exception as exc:
        raise SourceFailure("error", f"collinfo failed: {exc}")
    indexes = []
    for item in collections:
        if not isinstance(item, dict):
            continue
        idx = item.get("id")
        api = item.get("cdx-api")
        if idx and api:
            indexes.append((str(idx), str(api)))
    if not indexes:
        raise SourceFailure("error", "no Common Crawl indexes found")
    indexes.sort(key=lambda x: x[0], reverse=True)
    chosen = indexes[:max(1, df.cfg.cc_indexes)]
    limit = max(1, min(df.cfg.cc_limit, df.cfg.source_limit))
    async def one(idx: str, api: str) -> tuple[str, list[str], str]:
        params = {
            "url": f"*.{df.domain}", "output": "json", "filter": "status:200",
            "collapse": "urlkey", "limit": str(limit),
        }
        rr = await df.source_get(api, params=params, headers={"Accept": "application/x-ndjson, application/json"}, timeout=max(df.cfg.source_timeout, 90.0), retries=1)
        if rr.status != 200:
            return idx, [], f"HTTP {rr.status}"
        urls: list[str] = []
        txt = (rr.text or "").lstrip("\ufeff").strip()
        if not txt:
            return idx, [], "empty"
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            u = obj.get("url")
            if isinstance(u, str):
                urls.append(u)
        return idx, urls, ""
    outcomes = await asyncio.gather(*(one(i, a) for i, a in chosen), return_exceptions=True)
    emitted = 0
    ok_indexes = 0
    failures: list[str] = []
    total_rows = 0
    for res in outcomes:
        if isinstance(res, Exception):
            failures.append(type(res).__name__)
            continue
        idx, urls, err = res
        if err:
            failures.append(f"{idx}:{err}")
            continue
        ok_indexes += 1
        total_rows += len(urls)
        for u in urls:
            if df.emit_url(u, "commoncrawl"):
                emitted += 1
    if ok_indexes == 0:
        raise SourceFailure("error", "all indexes failed: " + ", ".join(failures)[:300])
    note = f"{ok_indexes}/{len(chosen)} indexes, {total_rows} rows"
    if failures:
        note += "; failed: " + ", ".join(failures)[:200]
    return note


async def src_kaeferjaeger(df: "DeepFind") -> str:
    """Extract in-scope subdomains from Kaeferjaeger SNI/IP range dumps.

    Files are ip:port -- [sni1 sni2 ...] lines (hundreds of MB each) sorted by IP.
    They are streamed and filtered client-side, so only target-domain lines are
    parsed. Full files are read by default; use --kaeferjaeger-providers to pick
    providers or --kaeferjaeger-max-bytes to cap each file.
    """
    if df.cfg.no_kaeferjaeger:
        raise SourceFailure("skipped", "disabled by --no-kaeferjaeger")
    spec = (df.cfg.kaeferjaeger_providers or "").strip().lower()
    if not spec or spec == "all":
        providers = list(KAEFERJAEGER_PROVIDERS)
    else:
        providers = []
        for raw in spec.split(","):
            p = raw.strip().lower()
            if not p:
                continue
            if p == "all":
                providers.extend(KAEFERJAEGER_PROVIDERS)
                continue
            if not re.match(r"^[a-z0-9_-]+$", p):
                raise SourceFailure("error", f"invalid provider name: {raw!r}")
            providers.append(p)
        providers = list(dict.fromkeys(providers))
    if not providers:
        raise SourceFailure("error", "no Kaeferjaeger providers selected")
    limit = max(1, df.cfg.source_limit)
    max_bytes = max(0, df.cfg.kaeferjaeger_max_bytes)
    seen_hosts: set[str] = set()

    async def one(provider: str) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "provider": provider, "bytes": 0, "lines": 0, "hosts": 0,
            "capped": False, "stopped": False, "error": "",
        }
        if len(seen_hosts) >= limit:
            stats["stopped"] = True
            return stats

        def on_line(raw: bytes) -> bool:
            stats["lines"] += 1
            line = raw.decode("utf-8", "replace")
            # Wildcard SNI entries such as *.foo.example.com -> foo.example.com.
            if "*." in line:
                line = line.replace("*.", " ")
            for h in extract_hosts(line, df.domain, limit=2000):
                if h in seen_hosts:
                    continue
                seen_hosts.add(h)
                df.emit_host(h, "kaeferjaeger")
                stats["hosts"] += 1
                if len(seen_hosts) >= limit:
                    return False
            return True

        try:
            _, nbytes, stopped, capped = await df.stream_lines_containing(
                KAEFERJAEGER_SNI_URL.format(provider=provider), df.domain, on_line,
                accept="text/plain,*/*", max_bytes=max_bytes,
            )
            stats["bytes"] = nbytes
            stats["stopped"] = stopped
            stats["capped"] = capped
        except SourceFailure as exc:
            stats["error"] = exc.message[:160]
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            stats["error"] = f"{type(exc).__name__}: {exc}"[:160]
        return stats

    outcomes = await asyncio.gather(*(one(p) for p in providers))
    ok = [o for o in outcomes if not o["error"]]
    if not ok:
        raise SourceFailure("error", "; ".join(f"{o['provider']}: {o['error']}" for o in outcomes)[:400])
    total_bytes = sum(int(o["bytes"]) for o in ok)
    parts: list[str] = []
    for o in outcomes:
        tag = (f"{o['provider']}:{o['bytes'] / 1_000_000:.1f}MB/"
               f"{o['lines']}lines/{o['hosts']}hosts")
        if o["capped"]:
            tag += "/capped"
        if o["stopped"]:
            tag += "/stopped"
        if o["error"]:
            tag += f"/ERR({o['error']})"
        parts.append(tag)
    note = (f"{len(ok)}/{len(outcomes)} providers, {total_bytes / 1_000_000:.1f}MB scanned, "
            f"{len(seen_hosts)} hosts; " + "; ".join(parts))
    return note[:390]


# ---------------------------------------------------------------------------
# Optional API-key connectors
# ---------------------------------------------------------------------------

async def src_otx(df: "DeepFind") -> str:
    key = df.get_key("OTX_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing OTX_API_KEY")
    headers = {"X-OTX-API-KEY": key, "Accept": "application/json"}
    emitted = 0
    pages = 0
    had_error: Optional[HttpResult] = None
    for page in range(1, 6):
        r = await df.source_get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{df.domain}/passive_dns",
            params={"limit": 500, "page": page}, headers=headers, timeout=df.cfg.source_timeout, retries=1,
        )
        if r.status != 200:
            had_error = r
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        if not isinstance(data, dict):
            break
        pages += 1
        rows = data.get("passive_dns") or []
        if not isinstance(rows, list):
            rows = []
        for row in rows:
            if isinstance(row, dict):
                h = normalize_host(row.get("hostname") or row.get("host") or "", df.domain)
                if h:
                    df.emit_host(h, "otx")
                    emitted += 1
        if not data.get("has_next") or not rows:
            break
    if pages == 0 and had_error is not None:
        _http_fail(had_error)
    for page in range(1, 4):
        r = await df.source_get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{df.domain}/url_list",
            params={"limit": 500, "page": page}, headers=headers, timeout=df.cfg.source_timeout, retries=1,
        )
        if r.status != 200:
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        if not isinstance(data, dict):
            break
        rows = data.get("url_list") or []
        if not isinstance(rows, list):
            rows = []
        for row in rows:
            if isinstance(row, dict):
                u = row.get("url") or row.get("url_full")
                if isinstance(u, str):
                    df.emit_url(u, "otx")
                    emitted += 1
        if not data.get("has_next") or not rows:
            break
    return f"OTX passive DNS/URL list ({emitted} emissions)"


async def src_urlscan(df: "DeepFind") -> str:
    key = df.get_key("URLSCAN_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing URLSCAN_API_KEY (keyless URLScan search ignores domain filters)")
    headers = {"API-Key": key, "Accept": "application/json"}
    r = await df.source_get(
        "https://urlscan.io/api/v1/search/",
        params={"q": f"page.domain:{df.domain}", "size": 1000}, headers=headers,
        timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    results = data.get("results") if isinstance(data, dict) else []
    if not isinstance(results, list):
        results = []
    uuids: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        uid = item.get("_id")
        if uid and isinstance(uid, str):
            uuids.append(uid)
        for path in (("page", "url"), ("task", "url"), ("canonical", "page", "url")):
            cur: Any = item
            for p in path:
                cur = cur.get(p) if isinstance(cur, dict) else None
            if isinstance(cur, str) and df.emit_url(cur, "urlscan-search"):
                pass
    emitted = 0
    for uid in uuids[:max(0, df.cfg.urlscan_results)]:
        rr = await df.source_get(f"https://urlscan.io/api/v1/result/{uid}/", headers=headers, timeout=df.cfg.source_timeout, retries=0)
        if rr.status != 200:
            continue
        try:
            obj = _json_parse(rr)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        emitted += emit_from_json_generic(df, obj, "urlscan", limit=df.cfg.source_limit)
    return f"{len(results)} scans, {min(len(uuids), df.cfg.urlscan_results)} result payloads fetched"


async def src_virustotal(df: "DeepFind") -> str:
    key = df.get_key("VIRUSTOTAL_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing VIRUSTOTAL_API_KEY")
    headers = {"x-apikey": key, "Accept": "application/json"}
    url: Optional[str] = f"https://www.virustotal.com/api/v3/domains/{df.domain}/subdomains"
    params: Optional[dict[str, Any]] = {"limit": 40}
    pages = 0
    rows = 0
    while url and pages < 8:
        r = await df.source_get(url, params=params, headers=headers, timeout=df.cfg.source_timeout, retries=1)
        if r.status != 200:
            if pages == 0:
                _http_fail(r)
            break
        data = _json_parse(r)
        if not isinstance(data, dict):
            break
        pages += 1
        items = data.get("data") or []
        if not isinstance(items, list):
            items = []
        rows += len(items)
        for item in items:
            if not isinstance(item, dict):
                continue
            h = normalize_host(item.get("id") or "", df.domain)
            if h:
                df.emit_host(h, "virustotal")
            attrs = item.get("attributes") or {}
            if isinstance(attrs, dict):
                for k in ("value", "host_name", "url"):
                    v = attrs.get(k)
                    if isinstance(v, str):
                        if v.lower().startswith("http"):
                            df.emit_url(v, "virustotal")
                        else:
                            h2 = normalize_host(v, df.domain)
                            if h2:
                                df.emit_host(h2, "virustotal")
        nxt = ((data.get("links") or {}).get("next")) if isinstance(data.get("links"), dict) else None
        if not nxt or not items:
            break
        url = str(nxt)
        params = None
    return f"{rows} subdomain records across {pages} page(s)"


async def src_securitytrails(df: "DeepFind") -> str:
    key = df.get_key("SECURITYTRAILS_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing SECURITYTRAILS_API_KEY")
    headers = {"APIKEY": key, "Accept": "application/json"}
    r = await df.source_get(
        f"https://api.securitytrails.com/v1/domain/{df.domain}/subdomains",
        params={"children_only": "false", "include_inactive": "true"},
        headers=headers, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    subs = data.get("subdomains") if isinstance(data, dict) else None
    if not isinstance(subs, list):
        subs = []
    emitted = 0
    for label in subs:
        if not isinstance(label, str) or not label:
            continue
        name = label if label == df.domain or label.endswith("." + df.domain) else f"{label}.{df.domain}"
        h = normalize_host(name, df.domain)
        if h:
            df.emit_host(h, "securitytrails")
            emitted += 1
    if not emitted and isinstance(data, dict):
        emit_from_json_generic(df, data, "securitytrails")
    return f"{len(subs)} subdomain labels"


async def src_shodan(df: "DeepFind") -> str:
    key = df.get_key("SHODAN_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing SHODAN_API_KEY")
    r = await df.source_get(
        f"https://api.shodan.io/dns/domain/{df.domain}", params={"key": key},
        headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    emitted = 0
    if isinstance(data, dict):
        for label in data.get("subdomains") or []:
            if isinstance(label, str) and label:
                h = normalize_host(f"{label}.{df.domain}", df.domain)
                if h:
                    df.emit_host(h, "shodan")
                    emitted += 1
        for rec in data.get("data") or []:
            if not isinstance(rec, dict):
                continue
            sub = rec.get("subdomain")
            if isinstance(sub, str) and sub:
                h = normalize_host(f"{sub}.{df.domain}", df.domain)
                if h:
                    df.emit_host(h, "shodan")
                    emitted += 1
            val = rec.get("value")
            if isinstance(val, str):
                if val.lower().startswith("http"):
                    df.emit_url(val, "shodan")
                else:
                    h = normalize_host(val, df.domain)
                    if h:
                        df.emit_host(h, "shodan")
                        emitted += 1
    return f"{emitted} in-scope DNS records"


async def src_netlas(df: "DeepFind") -> str:
    key = df.get_key("NETLAS_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing NETLAS_API_KEY")
    headers = {"Accept": "application/json", "Authorization": f"Bearer {key}", "X-API-Key": key}
    emitted = 0
    total = 0
    for page in range(3):
        start = page * 100
        r = await df.source_get(
            "https://app.netlas.io/api/domains/",
            params={"q": f"domain:*.{df.domain}", "size": 100, "start": start},
            headers=headers, timeout=max(df.cfg.source_timeout, 60.0), retries=1,
        )
        if r.status != 200:
            if page == 0:
                _http_fail(r)
            break
        data = _json_parse(r)
        items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(items, list) or not items:
            break
        total += len(items)
        emit_from_json_generic(df, items, "netlas")
        emitted += len(items)
        if len(items) < 100:
            break
    return f"{total} Netlas domain records"


async def src_fullhunt(df: "DeepFind") -> str:
    key = df.get_key("FULLHUNT_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing FULLHUNT_API_KEY")
    r = await df.source_get(
        f"https://fullhunt.io/api/v1/domain/{df.domain}/subdomains",
        params={"resolvable_only": "1"}, headers={"X-API-KEY": key, "Accept": "application/json"},
        timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    emitted = 0
    if isinstance(data, dict):
        for keyname in ("hosts", "subdomains", "result"):
            vals = data.get(keyname)
            if isinstance(vals, list):
                for item in vals:
                    name = item if isinstance(item, str) else (item.get("host") or item.get("domain") or item.get("hostname") or "") if isinstance(item, dict) else ""
                    h = normalize_host(name, df.domain)
                    if h:
                        df.emit_host(h, "fullhunt")
                        emitted += 1
    if not emitted:
        emit_from_json_generic(df, data, "fullhunt")
    return "FullHunt subdomains"


async def src_leakix(df: "DeepFind") -> str:
    key = df.get_key("LEAKIX_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing LEAKIX_API_KEY")
    r = await df.source_get(
        f"https://leakix.net/api/subdomains/{df.domain}",
        headers={"api-key": key, "accept": "application/json"},
        timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    rows = data if isinstance(data, list) else (data.get("subdomains") if isinstance(data, dict) else [])
    emitted = 0
    if isinstance(rows, list):
        for item in rows:
            name = item if isinstance(item, str) else (item.get("subdomain") or item.get("host") or item.get("domain") or "") if isinstance(item, dict) else ""
            h = normalize_host(name, df.domain)
            if h:
                df.emit_host(h, "leakix")
                emitted += 1
    if not emitted:
        emit_from_json_generic(df, data, "leakix")
    return f"{len(rows) if isinstance(rows, list) else 0} LeakIX rows"


async def src_censys(df: "DeepFind") -> str:
    pat = df.get_key("CENSYS_PAT")
    if not pat:
        raise SourceFailure("skipped", "missing CENSYS_PAT")
    headers = {"Authorization": f"Bearer {pat}", "Accept": "application/json", "Content-Type": "application/json"}
    org = df.get_key("CENSYS_ORG_ID")
    if org:
        headers["X-Organization-ID"] = org
    body = {
        "query": f'host.services.cert.names: "{df.domain}"',
        "page_size": 100,
        "fields": ["host.ip", "host.names", "host.services.cert.names"],
    }
    r = await df.source_get(
        "https://api.platform.censys.io/v3/global/search/query",
        method="POST", json_body=body, headers=headers, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    emit_from_json_generic(df, data, "censys")
    return "Censys certificate search"


async def src_fofa(df: "DeepFind") -> str:
    email = df.get_key("FOFA_EMAIL")
    key = df.get_key("FOFA_KEY")
    if not email or not key:
        raise SourceFailure("skipped", "missing FOFA_EMAIL and/or FOFA_KEY")
    q = f'domain="{df.domain}"'
    qb64 = base64.b64encode(q.encode()).decode()
    r = await df.source_get(
        "https://fofa.info/api/v1/search/all",
        params={"email": email, "key": key, "qbase64": qb64, "size": 100, "page": 1},
        headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    if isinstance(data, dict) and data.get("error"):
        raise SourceFailure("error", f"FOFA error: {data.get('errmsg') or data.get('error')}")
    emit_from_json_generic(df, data, "fofa")
    return "FOFA search page 1"


async def src_zoomeye(df: "DeepFind") -> str:
    key = df.get_key("ZOOMEYE_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing ZOOMEYE_API_KEY")
    qb64 = base64.b64encode(f'domain="{df.domain}"'.encode()).decode()
    r = await df.source_get(
        "https://api.zoomeye.org/v2/search", method="POST",
        json_body={"qbase64": qb64, "page": 1, "pagesize": 100},
        headers={"API-KEY": key, "Accept": "application/json"},
        timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    emit_from_json_generic(df, data, "zoomeye")
    return "ZoomEye search page 1"


async def src_hunterhow(df: "DeepFind") -> str:
    key = df.get_key("HUNTERHOW_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing HUNTERHOW_API_KEY")
    qb64 = quote(base64.b64encode(f'domain="{df.domain}"'.encode()).decode(), safe="")
    today = datetime.now(timezone.utc).date()
    start = (today - timedelta(days=365)).isoformat()
    end = today.isoformat()
    url = (f"https://api.hunter.how/search?api-key={quote(key, safe='')}&query={qb64}"
           f"&start_time={start}&end_time={end}&page=1&page_size=100")
    r = await df.source_get(url, headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1)
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    emit_from_json_generic(df, data, "hunter.how")
    return "Hunter.how search page 1"


async def src_merklemap(df: "DeepFind") -> str:
    key = df.get_key("MERKLEMAP_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing MERKLEMAP_API_KEY")
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    emitted = 0
    rows = 0
    for page in range(5):
        r = await df.source_get(
            "https://api.merklemap.com/v1/search",
            params={"query": f"*.{df.domain}", "type": "wildcard", "page": page},
            headers=headers, timeout=df.cfg.source_timeout, retries=1,
        )
        if r.status != 200:
            if page == 0:
                _http_fail(r)
            break
        data = _json_parse(r)
        results = data.get("results") if isinstance(data, dict) else data
        if not isinstance(results, list) or not results:
            break
        rows += len(results)
        for item in results:
            if not isinstance(item, dict):
                continue
            h = normalize_host(item.get("hostname") or item.get("host") or item.get("domain") or "", df.domain)
            if h:
                df.emit_host(h, "merklemap")
                emitted += 1
        if len(results) < 50:
            break
    return f"{rows} rows"


async def src_chaos(df: "DeepFind") -> str:
    key = df.get_key("CHAOS_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing CHAOS_API_KEY")
    headers = {"Authorization": key, "Accept": "application/json"}
    r = await df.source_get(
        f"https://dns.projectdiscovery.io/dns/{df.domain}/subdomains",
        headers=headers, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    subs = data.get("subdomains") if isinstance(data, dict) else None
    emitted = 0
    if isinstance(subs, list):
        for name in subs:
            if not isinstance(name, str) or not name.strip():
                continue
            name = name.strip()
            fqdn = name if name == df.domain or name.endswith("." + df.domain) else f"{name}.{df.domain}"
            h = normalize_host(fqdn, df.domain)
            if h:
                df.emit_host(h, "chaos")
                emitted += 1
    if not emitted:
        emit_from_json_generic(df, data, "chaos")
    return f"{len(subs) if isinstance(subs, list) else 0} Chaos subdomains"


async def src_github_code(df: "DeepFind") -> str:
    token = df.get_key("GITHUB_TOKEN")
    if not token:
        raise SourceFailure("skipped", "missing GITHUB_TOKEN")
    headers = {
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    r = await df.source_get(
        "https://api.github.com/search/code", params={"q": f'"{df.domain}"', "per_page": 100},
        headers=headers, timeout=df.cfg.source_timeout, retries=1,
    )
    if r.status != 200:
        _http_fail(r)
    data = _json_parse(r)
    items = data.get("items") if isinstance(data, dict) else []
    found = 0
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            texts: list[str] = []
            for tm in item.get("text_matches") or []:
                if isinstance(tm, dict) and isinstance(tm.get("fragment"), str):
                    texts.append(tm["fragment"])
            texts.append(str(item.get("html_url") or ""))
            for txt in texts:
                for h in extract_hosts(txt, df.domain, limit=100):
                    df.emit_host(h, "github-code")
                    found += 1
                for m in _FULL_URL_RE.finditer(txt):
                    if df.emit_url(m.group(0), "github-code"):
                        found += 1
    return f"{len(items) if isinstance(items, list) else 0} code results"


# ---------------------------------------------------------------------------
# Optional search-engine connectors (dork execution when keys are configured)
# ---------------------------------------------------------------------------

def auto_search_queries(domain: str) -> list[str]:
    return [
        f"site:*.{domain} -site:www.{domain}",
        f"site:*.*.{domain}",
        f"site:{domain} inurl:dev | inurl:staging | inurl:test",
        f"site:{domain} inurl:api | inurl:swagger",
        f"site:{domain} inurl:admin | inurl:portal | inurl:dashboard",
        f"site:{domain} ext:php | ext:aspx | ext:jsp | ext:env | ext:bak",
    ]


def _emit_search_hits(df: "DeepFind", source: str, url: Any = None, title: Any = None,
                      snippet: Any = None, extra_text: Any = None) -> int:
    found = 0
    if isinstance(url, str) and url.lower().startswith(("http://", "https://")):
        if df.emit_url(url, source):
            found += 1
    for txt in (url, title, snippet, extra_text):
        if isinstance(txt, str) and txt:
            for h in extract_hosts(txt, df.domain, limit=100):
                df.emit_host(h, source)
                found += 1
            for m in _FULL_URL_RE.finditer(txt):
                if df.emit_url(m.group(0), source):
                    found += 1
    return found


async def src_serper(df: "DeepFind") -> str:
    key = df.get_key("SERPER_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing SERPER_API_KEY")
    headers = {"X-API-KEY": key, "Content-Type": "application/json", "Accept": "application/json"}
    total = 0
    for q in auto_search_queries(df.domain):
        r = await df.source_get("https://google.serper.dev/search", method="POST", json_body={"q": q, "num": 100, "gl": "us", "hl": "en"}, headers=headers, timeout=df.cfg.source_timeout, retries=1)
        if r.status != 200:
            if total == 0:
                _http_fail(r)
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        for item in (data.get("organic") or []) if isinstance(data, dict) else []:
            if isinstance(item, dict):
                _emit_search_hits(df, "serper", item.get("link"), item.get("title"), item.get("snippet"))
                total += 1
    return f"{total} search hits"


async def src_brave(df: "DeepFind") -> str:
    key = df.get_key("BRAVE_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing BRAVE_API_KEY")
    headers = {"X-Subscription-Token": key, "Accept": "application/json"}
    total = 0
    for q in auto_search_queries(df.domain):
        r = await df.source_get("https://api.search.brave.com/res/v1/web/search", params={"q": q, "count": 20}, headers=headers, timeout=df.cfg.source_timeout, retries=1)
        if r.status != 200:
            if total == 0:
                _http_fail(r)
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        results = ((data.get("web") or {}).get("results") or []) if isinstance(data, dict) else []
        for item in results:
            if isinstance(item, dict):
                _emit_search_hits(df, "brave-search", item.get("url"), item.get("title"), item.get("description"))
                total += 1
    return f"{total} search hits"


async def src_google_cse(df: "DeepFind") -> str:
    key = df.get_key("GOOGLE_CSE_KEY")
    cx = df.get_key("GOOGLE_CSE_CX")
    if not key or not cx:
        raise SourceFailure("skipped", "missing GOOGLE_CSE_KEY and/or GOOGLE_CSE_CX")
    total = 0
    for q in auto_search_queries(df.domain):
        r = await df.source_get("https://www.googleapis.com/customsearch/v1", params={"key": key, "cx": cx, "q": q, "num": 10}, headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1)
        if r.status != 200:
            if total == 0:
                _http_fail(r)
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        for item in (data.get("items") or []) if isinstance(data, dict) else []:
            if isinstance(item, dict):
                _emit_search_hits(df, "google-cse", item.get("link"), item.get("title"), item.get("snippet"))
                total += 1
    return f"{total} search hits"


async def src_searchapi(df: "DeepFind") -> str:
    key = df.get_key("SEARCHAPI_API_KEY")
    if not key:
        raise SourceFailure("skipped", "missing SEARCHAPI_API_KEY")
    total = 0
    for q in auto_search_queries(df.domain):
        r = await df.source_get("https://www.searchapi.io/api/v1/search", params={"engine": "google", "q": q, "api_key": key}, headers={"Accept": "application/json"}, timeout=df.cfg.source_timeout, retries=1)
        if r.status != 200:
            if total == 0:
                _http_fail(r)
            break
        try:
            data = _json_parse(r)
        except Exception:
            break
        for item in (data.get("organic_results") or []) if isinstance(data, dict) else []:
            if isinstance(item, dict):
                _emit_search_hits(df, "searchapi", item.get("link"), item.get("title"), item.get("snippet"))
                total += 1
    return f"{total} search hits"


SOURCE_CONNECTORS: list[tuple[str, Callable[["DeepFind"], Any]]] = [
    ("crt.sh", src_crtsh),
    ("certspotter", src_certspotter),
    ("crt.name", src_crtname),
    ("dnsrift", src_dnsrift),
    ("subdomain.center", src_subdomain_center),
    ("cyberatlas", src_cyberatlas),
    ("domainee", src_domainee),
    ("hackertarget", src_hackertarget),
    ("hackertarget-axfr", src_hackertarget_zone),
    ("rapiddns", src_rapiddns),
    ("robtex", src_robtex),
    ("kaeferjaeger", src_kaeferjaeger),
    ("wayback", src_wayback),
    ("arquivo.pt", src_arquivo),
    ("commoncrawl", src_commoncrawl),
    ("otx", src_otx),
    ("urlscan", src_urlscan),
    ("virustotal", src_virustotal),
    ("securitytrails", src_securitytrails),
    ("shodan", src_shodan),
    ("netlas", src_netlas),
    ("fullhunt", src_fullhunt),
    ("leakix", src_leakix),
    ("censys", src_censys),
    ("fofa", src_fofa),
    ("zoomeye", src_zoomeye),
    ("hunter.how", src_hunterhow),
    ("merklemap", src_merklemap),
    ("chaos", src_chaos),
    ("github-code", src_github_code),
    ("serper", src_serper),
    ("brave-search", src_brave),
    ("google-cse", src_google_cse),
    ("searchapi", src_searchapi),
]


# ---------------------------------------------------------------------------
# HTTP helpers for the engine
# ---------------------------------------------------------------------------

async def read_limited(content: Any, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await content.read(65536)
        if not chunk:
            break
        if total + len(chunk) > limit:
            chunks.append(chunk[:max(0, limit - total)])
            total = limit
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def decode_bytes(body: bytes, charset: Optional[str]) -> str:
    if not body:
        return ""
    encodings = []
    if charset:
        encodings.append(charset)
    encodings.extend(["utf-8", "utf-8-sig", "latin-1"])
    for enc in encodings:
        try:
            codecs.lookup(enc)
            return body.decode(enc, errors="replace")
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def parse_retry_after(res: HttpResult) -> Optional[float]:
    raw = res.headers.get("retry-after", "").strip()
    if not raw:
        return None
    try:
        return max(0.0, min(float(raw), 20.0))
    except ValueError:
        return None


def is_parsable_response(r: HttpResult, url: str) -> bool:
    ct = (r.content_type or "").lower().split(";", 1)[0].strip()
    ext = path_extension(url_path(url))
    if r.body and b"\x00" in r.body[:2048]:
        return False
    if ct.startswith(("image/", "audio/", "video/", "font/")):
        return False
    if any(x in ct for x in ("pdf", "zip", "gzip", "octet-stream", "wasm", "protobuf", "msdownload", "x-shockwave", "x-msdownload", "cab", "rar", "7z")):
        return ext in TEXT_EXTENSIONS and "octet-stream" in ct
    if not r.text:
        return False
    if not ct:
        return True
    if any(x in ct for x in ("text/", "html", "json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "graphql", "yaml", "csv")):
        return True
    if ext in TEXT_EXTENSIONS:
        return True
    head = r.text.lstrip()[:200].lower()
    return head.startswith(("<!doctype", "<html", "{", "[", "<?xml"))


# ---------------------------------------------------------------------------
# DeepFind engine
# ---------------------------------------------------------------------------

class DeepFind:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.domain = cfg.domain
        self.started_at = utcnow()
        self.t0 = time.monotonic()
        self.deadline: Optional[float] = self.t0 + cfg.time_limit if cfg.time_limit and cfg.time_limit > 0 else None
        self.store = Store(cfg)
        self.log = logging.getLogger(TOOL_NAME)
        self.session: Optional[aiohttp.ClientSession] = None
        self.source_sem = asyncio.Semaphore(max(1, cfg.source_concurrency))
        self.global_sem = asyncio.Semaphore(max(1, cfg.concurrency))
        self._host_sems: dict[str, asyncio.Semaphore] = {}
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._host_last: dict[str, float] = {}
        self.heap: list[tuple[int, int, str, int, str]] = []
        self.seq = 0
        self.queued: set[str] = set()
        self.active_items: list[tuple[int, int, str, int, str]] = []
        self.source_seen: dict[str, dict[str, int]] = defaultdict(lambda: {"hosts": 0, "urls": 0})
        self.source_records: list[dict[str, Any]] = []
        self.current_round = 0
        self.round_limit_reached = False
        self.fetch_limit_reached = False
        self.time_limit_reached = False
        self.sources_skipped_resume = False
        self._last_emitted_round_done = 0

    # -- environment / logging -------------------------------------------------
    def get_key(self, name: str) -> str:
        return (os.environ.get(name) or "").strip()

    def _setup_logging(self) -> None:
        self.log.setLevel(logging.DEBUG)
        self.log.propagate = False
        for h in list(self.log.handlers):
            self.log.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")
        fh = logging.FileHandler(self.cfg.output_dir / "run.log", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        self.log.addHandler(fh)
        if not self.cfg.quiet:
            sh = logging.StreamHandler(sys.stderr)
            sh.setLevel(logging.DEBUG if self.cfg.verbose else logging.INFO)
            sh.setFormatter(fmt)
            self.log.addHandler(sh)

    # -- session and generic source HTTP --------------------------------------
    async def _open_session(self) -> None:
        connector = aiohttp.TCPConnector(limit=max(20, self.cfg.concurrency + self.cfg.source_concurrency + 10), ttl_dns_cache=300, ssl=False)
        self.session = aiohttp.ClientSession(connector=connector, trust_env=False, max_line_size=65536, max_field_size=65536)

    async def source_get(self, url: str, *, params: Optional[dict[str, Any]] = None,
                         headers: Optional[dict[str, str]] = None, timeout: Optional[float] = None,
                         retries: int = 2, method: str = "GET",
                         data: Any = None, json_body: Any = None) -> HttpResult:
        assert self.session is not None
        to = float(timeout or self.cfg.source_timeout)
        hdrs = {"User-Agent": self.cfg.user_agent, "Accept": "*/*"}
        if headers:
            hdrs.update(headers)
        last = HttpResult(url=url)
        for attempt in range(max(0, retries) + 1):
            t0 = time.monotonic()
            try:
                cto = aiohttp.ClientTimeout(total=to, connect=min(15.0, to), sock_read=to)
                async with self.session.request(method, url, params=params, headers=hdrs, data=data, json=json_body, timeout=cto, allow_redirects=True, ssl=False) as resp:
                    body, truncated = await read_limited(resp.content, self.cfg.max_source_bytes)
                    ct = resp.headers.get("Content-Type", "")
                    hmap = {k.lower(): v for k, v in resp.headers.items()}
                    text = decode_bytes(body, resp.charset)
                    last = HttpResult(
                        status=resp.status, url=url, final_url=str(resp.url), headers=hmap,
                        text=text, content_type=ct, size=len(body), truncated=truncated,
                        elapsed=time.monotonic() - t0, body=body,
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
                last = HttpResult(url=url, final_url=url, error=f"{type(exc).__name__}: {exc}", elapsed=time.monotonic() - t0)
            if (last.status == 0 or last.status in RETRY_STATUSES) and attempt < retries:
                wait = parse_retry_after(last) if last.status else None
                if wait is None:
                    wait = min(2.0 ** (attempt + 1) + random.uniform(0, 0.5), 12.0)
                await asyncio.sleep(wait)
                continue
            return last
        return last

    async def stream_lines_containing(self, url: str, needle: str,
                                      on_line: Callable[[bytes], bool], *,
                                      headers: Optional[dict[str, str]] = None,
                                      timeout: Optional[float] = None,
                                      max_bytes: int = 0,
                                      accept: str = "*/*") -> tuple[int, int, bool, bool]:
        """Stream a large text response and call on_line for complete lines containing needle.

        Useful for multi-hundred-MB SNI/IP range dumps: only chunks containing the
        needle are split into lines, so memory use stays small and non-matching
        data is skipped cheaply. on_line returns False to stop early.
        Returns (status, bytes_read, stopped_early, byte_cap_reached).
        """
        assert self.session is not None
        to = float(timeout or self.cfg.source_timeout)
        hdrs = {"User-Agent": self.cfg.user_agent, "Accept": accept}
        if headers:
            hdrs.update(headers)
        cto = aiohttp.ClientTimeout(total=None, connect=min(15.0, to), sock_read=to)
        needle_b = needle.lower().encode("ascii", "ignore")
        bytes_read = 0
        stopped = False
        capped = False
        status = 0
        async with self.session.get(url, headers=hdrs, timeout=cto, allow_redirects=True, ssl=False) as resp:
            status = resp.status
            if resp.status != 200:
                body, _ = await read_limited(resp.content, 4096)
                text = decode_bytes(body, resp.charset)
                rr = HttpResult(
                    status=resp.status, url=url, final_url=str(resp.url),
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    text=text, content_type=resp.headers.get("Content-Type", ""), size=len(body),
                )
                _http_fail(rr)
            carry = b""
            async for chunk in resp.content.iter_any():
                if not chunk:
                    continue
                if max_bytes and bytes_read >= max_bytes:
                    capped = True
                    break
                if max_bytes and bytes_read + len(chunk) > max_bytes:
                    chunk = chunk[:max_bytes - bytes_read]
                    capped = True
                bytes_read += len(chunk)
                data = carry + chunk
                last_nl = data.rfind(b"\n")
                if last_nl >= 0:
                    complete = data[:last_nl]
                    carry = data[last_nl + 1:]
                    if needle_b in complete.lower():
                        for line in complete.split(b"\n"):
                            if needle_b not in line.lower():
                                continue
                            if on_line(line) is False:
                                stopped = True
                                break
                else:
                    carry = data
                    # Defensive bound for pathological single lines.
                    if len(carry) > 1_000_000:
                        carry = carry[-65536:]
                if stopped or capped:
                    break
            if not stopped and not capped and carry and needle_b in carry.lower():
                if on_line(carry) is False:
                    stopped = True
        return status, bytes_read, stopped, capped

    # -- discovery emission / queueing ----------------------------------------
    def _source_seen(self, source: str) -> dict[str, int]:
        return self.source_seen[source]

    def _enqueue(self, url: str, depth: int, priority: Optional[int] = None, parent: Optional[str] = None) -> None:
        if self.cfg.no_crawl or self.cfg.only_sources or not is_fetchable_url(url):
            return
        if url in self.store.fetched or url in self.queued:
            return
        if depth > self.cfg.max_depth:
            return
        self.seq += 1
        if priority is None:
            priority = host_crawl_priority(url)
        heapq.heappush(self.heap, (int(priority), self.seq, url, int(depth), parent or ""))
        self.queued.add(url)

    def _add_root_for_host(self, host: str, source: str, force: bool = False) -> None:
        root = normalize_url(f"https://{host}/", domain=self.domain)
        if not root:
            return
        root_source = f"{source}:root"
        if root not in self.store.urls:
            self.store.add_url(root, root_source, parent=None)
        if root not in self.store.fetched and root not in self.queued:
            self._enqueue(root, 0, priority=3, parent=None)

    def emit_host(self, host: Any, source: str, parent: Optional[str] = None, queue_root: bool = True) -> bool:
        h = normalize_host(host, self.domain)
        if not h:
            return False
        self._source_seen(source)["hosts"] += 1
        is_new = self.store.add_host(h, source, parent)
        if queue_root:
            self._add_root_for_host(h, source, force=is_new)
        return is_new

    def emit_url(self, raw: Any, source: str, *, base: Optional[str] = None, parent: Optional[str] = None,
                 depth: int = 0, priority: Optional[int] = None,
                 allow_any_relative: bool = False) -> bool:
        url = normalize_url(raw, base=base, domain=self.domain, allow_any_relative=allow_any_relative)
        if not url:
            return False
        self._source_seen(source)["urls"] += 1
        host = url_host(url)
        if host and host not in self.store.hosts:
            self.emit_host(host, source, parent=parent, queue_root=True)
        is_new = self.store.add_url(url, source, parent)
        if depth <= self.cfg.max_depth:
            self._enqueue(url, depth, priority=priority, parent=parent)
        return is_new

    # -- source phase ----------------------------------------------------------
    async def _run_one_source(self, name: str, fn: Callable[["DeepFind"], Any]) -> None:
        async with self.source_sem:
            t0 = time.monotonic()
            before_h = self.store.total_new_hosts
            before_u = self.store.total_new_urls
            seen = self.source_seen[name]
            before_found_h, before_found_u = seen["hosts"], seen["urls"]
            status = "ok"
            note = ""
            hard_timeout = max(180.0, self.cfg.source_timeout * 5 + 45.0)
            if name == "kaeferjaeger":
                hard_timeout = max(hard_timeout, 3600.0)
            try:
                self.log.debug("source start: %s", name)
                result = await asyncio.wait_for(fn(self), timeout=hard_timeout)
                if result:
                    note = str(result)
            except asyncio.TimeoutError:
                status = "error"
                note = f"hard timeout after {hard_timeout:.0f}s"
            except SourceFailure as exc:
                status = exc.status
                note = exc.message
            except asyncio.CancelledError:
                # Time budget cancellation: record partial result and re-raise.
                found_h = seen["hosts"] - before_found_h
                found_u = seen["urls"] - before_found_u
                self.store.record_source(name, "cancelled", found_h, found_u, self.store.total_new_hosts - before_h, self.store.total_new_urls - before_u, time.monotonic() - t0, "time budget reached")
                self.log.info("[source] %-18s cancelled (time budget) found_hosts=%d found_urls=%d", name, found_h, found_u)
                raise
            except Exception as exc:
                status = "error"
                note = f"{type(exc).__name__}: {exc}"
            found_h = seen["hosts"] - before_found_h
            found_u = seen["urls"] - before_found_u
            new_h = self.store.total_new_hosts - before_h
            new_u = self.store.total_new_urls - before_u
            if status == "ok" and found_h == 0 and found_u == 0:
                status = "empty"
            elapsed = time.monotonic() - t0
            note = note.replace("\t", " ").replace("\n", " ")[:400]
            self.store.record_source(name, status, found_h, found_u, new_h, new_u, elapsed, note)
            rec = {"source": name, "status": status, "found_hosts": found_h, "found_urls": found_u,
                   "new_hosts": new_h, "new_urls": new_u, "elapsed": round(elapsed, 2), "note": note}
            self.source_records.append(rec)
            if status in ("skipped",):
                self.log.info("[source] %-18s %-12s %s", name, status, note)
            elif status == "ok":
                self.log.info("[source] %-18s %-12s hosts=%-6d urls=%-6d new_hosts=%-6d new_urls=%-6d %.1fs %s",
                              name, status, found_h, found_u, new_h, new_u, elapsed, note[:90])
            else:
                self.log.warning("[source] %-18s %-12s %.1fs %s", name, status, elapsed, note[:160])

    async def run_sources(self) -> None:
        only = {x.strip().lower() for x in self.cfg.only_sources.split(",") if x.strip()}
        tasks = []
        for name, fn in SOURCE_CONNECTORS:
            if only and name.lower() not in only:
                continue
            tasks.append(asyncio.create_task(self._run_one_source(name, fn)))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # -- live fetch / crawl ----------------------------------------------------
    def _host_sem(self, host: str) -> asyncio.Semaphore:
        sem = self._host_sems.get(host)
        if sem is None:
            sem = asyncio.Semaphore(max(1, self.cfg.per_host_concurrency))
            self._host_sems[host] = sem
        return sem

    async def _host_gate(self, host: str) -> None:
        lock = self._host_locks.get(host)
        if lock is None:
            lock = asyncio.Lock()
            self._host_locks[host] = lock
        async with lock:
            now = time.monotonic()
            last = self._host_last.get(host)
            delay = max(0.0, self.cfg.host_delay)
            if last is not None and delay > 0:
                wait = last + delay - now
                if wait > 0:
                    await asyncio.sleep(wait)
            self._host_last[host] = time.monotonic()

    async def _request_hop(self, url: str) -> HttpResult:
        assert self.session is not None
        host = url_host(url)
        host_sem = self._host_sem(host)
        headers = {
            "User-Agent": self.cfg.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,text/css,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        last = HttpResult(url=url, final_url=url)
        for attempt in range(2):
            t0 = time.monotonic()
            try:
                async with host_sem:
                    await self._host_gate(host)
                    async with self.global_sem:
                        cto = aiohttp.ClientTimeout(total=self.cfg.timeout, connect=min(10.0, self.cfg.timeout), sock_read=self.cfg.timeout)
                        async with self.session.get(url, headers=headers, timeout=cto, allow_redirects=False, ssl=False) as resp:
                            ct = resp.headers.get("Content-Type", "")
                            base_ct = ct.lower().split(";", 1)[0].strip()
                            hmap = {k.lower(): v for k, v in resp.headers.items()}
                            if resp.status in (301, 302, 303, 307, 308):
                                resp.close()
                                last = HttpResult(status=resp.status, url=url, final_url=url, headers=hmap,
                                                  content_type=ct, elapsed=time.monotonic() - t0)
                            else:
                                skip_body = (
                                    resp.status in (204, 304) or
                                    base_ct.startswith(("image/", "audio/", "video/", "font/")) or
                                    any(x in base_ct for x in ("pdf", "zip", "gzip", "octet-stream", "wasm", "protobuf", "msdownload", "x-shockwave", "x-msdownload", "cab", "rar", "7z"))
                                )
                                if skip_body:
                                    resp.close()
                                    body, truncated = b"", False
                                    text = ""
                                else:
                                    body, truncated = await read_limited(resp.content, self.cfg.max_body_bytes)
                                    text = decode_bytes(body, resp.charset)
                                last = HttpResult(
                                    status=resp.status, url=url, final_url=url, headers=hmap,
                                    text=text, content_type=ct, size=len(body), truncated=truncated,
                                    elapsed=time.monotonic() - t0, body=body,
                                )
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
                last = HttpResult(url=url, final_url=url, error=f"{type(exc).__name__}: {exc}", elapsed=time.monotonic() - t0)
            if last.status in RETRY_STATUSES and last.status not in (301, 302, 303, 307, 308) and attempt == 0:
                wait = parse_retry_after(last)
                if wait is None:
                    wait = 1.5 + random.uniform(0, 0.5)
                await asyncio.sleep(wait)
                continue
            if last.status == 0 and attempt == 0:
                await asyncio.sleep(1.0 + random.uniform(0, 0.3))
                continue
            return last
        return last

    async def live_fetch(self, url: str) -> HttpResult:
        t0 = time.monotonic()
        current = url
        visited: set[str] = set()
        last = HttpResult(url=url, final_url=url)
        for _hop in range(6):
            if current in visited:
                last.error = "redirect loop"
                break
            visited.add(current)
            res = await self._request_hop(current)
            res.url = url
            res.final_url = current
            res.elapsed = time.monotonic() - t0
            last = res
            if res.status in (301, 302, 303, 307, 308):
                loc = res.headers.get("location", "")
                nxt = normalize_url(loc, base=current, domain=self.domain, allow_any_relative=True) if loc else None
                if not nxt:
                    res.error = "redirect target out of scope" if loc else "redirect without location"
                    return res
                if nxt in visited:
                    res.error = "redirect loop"
                    return res
                current = nxt
                continue
            return res
        if last.error == "":
            last.error = "too many redirects"
        last.elapsed = time.monotonic() - t0
        return last

    async def fetch_one(self, item: tuple[int, int, str, int, str]) -> None:
        priority, seq, url, depth, parent = item
        t0 = time.monotonic()
        try:
            res = await self.live_fetch(url)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            res = HttpResult(url=url, final_url=url, error=f"{type(exc).__name__}: {exc}")
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        self.store.record_http(url, res.status, res.content_type, res.size, res.final_url or url, elapsed_ms, "crawl")
        if res.status == 0:
            self.log.debug("fetch error %s: %s", url, res.error)
            return
        final = res.final_url or url
        if not is_in_scope_host(url_host(final), self.domain):
            self.log.debug("skip out-of-scope final URL %s -> %s", url, final)
            return
        if 200 <= res.status < 400:
            self.store.add_live_url(url)
            if final != url:
                fhost = url_host(final)
                if fhost and fhost not in self.store.hosts:
                    self.emit_host(fhost, "redirect", parent=url, queue_root=True)
                self.store.add_url(final, "redirect", parent=url)
                self.store.add_live_url(final)
        if not (200 <= res.status < 300):
            return
        if not is_parsable_response(res, final):
            return
        ct = (res.content_type or "").lower()
        if "javascript" in ct or "ecmascript" in ct or is_js_url(final):
            self.store.mark_js_url(url)
            if final != url:
                self.store.mark_js_url(final)
        try:
            for h in extract_hosts(res.text, self.domain, limit=3000):
                self.emit_host(h, "crawl", parent=final, queue_root=True)
            links = extract_urls_from_content(res.text, res.content_type, final, self.domain, self.cfg.max_links_per_page)
            for link in links:
                self.emit_url(link, "crawl", parent=final, depth=depth + 1, priority=host_crawl_priority(link))
            link_header = res.headers.get("link", "")
            if link_header:
                for m in re.finditer(r"<([^>]+)>", link_header):
                    self.emit_url(m.group(1), "crawl-header", base=final, parent=final, depth=depth + 1)
            self.log.debug("fetched %s -> %d %s (%d bytes, %d links, depth %d)", url, res.status, ct or "?", res.size, len(links), depth)
        except Exception as exc:
            self.log.debug("parse error for %s: %s", url, exc)

    def _pop_batch(self, max_items: int) -> list[tuple[int, int, str, int, str]]:
        batch: list[tuple[int, int, str, int, str]] = []
        while self.heap and len(batch) < max_items:
            item = heapq.heappop(self.heap)
            url = item[2]
            if url in self.store.fetched:
                self.queued.discard(url)
                continue
            batch.append(item)
        return batch

    def _time_exhausted(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def _restore_active(self) -> None:
        if not self.active_items:
            return
        for item in self.active_items:
            if item[2] not in self.store.fetched:
                heapq.heappush(self.heap, item)
                self.queued.add(item[2])
        self.active_items = []

    async def crawl(self) -> None:
        try:
            while True:
                if not self.heap:
                    break
                if self._time_exhausted():
                    self.time_limit_reached = True
                    self.log.warning("time limit reached; stopping crawl")
                    break
                if self.cfg.max_rounds and self.current_round >= self.cfg.max_rounds:
                    self.round_limit_reached = True
                    break
                if self.cfg.max_fetches and len(self.store.fetched) >= self.cfg.max_fetches:
                    self.fetch_limit_reached = True
                    break
                batch_cap = max(1, self.cfg.max_urls_per_round)
                if self.cfg.max_fetches:
                    remaining = self.cfg.max_fetches - len(self.store.fetched)
                    if remaining <= 0:
                        self.fetch_limit_reached = True
                        break
                    batch_cap = min(batch_cap, remaining)
                batch = self._pop_batch(batch_cap)
                if not batch:
                    if not self.heap:
                        break
                    continue
                self.current_round += 1
                self.active_items = batch
                before_h = self.store.total_new_hosts
                before_u = self.store.total_new_urls
                before_live = len(self.store.live_urls)
                await asyncio.gather(*(self.fetch_one(it) for it in batch))
                for it in batch:
                    self.queued.discard(it[2])
                self.active_items = []
                self._last_emitted_round_done = self.current_round
                self.log.info(
                    "round %d: fetched=%d live=+%d new_hosts=+%d new_urls=+%d queue=%d total_hosts=%d total_urls=%d",
                    self.current_round, len(batch), len(self.store.live_urls) - before_live,
                    self.store.total_new_hosts - before_h, self.store.total_new_urls - before_u,
                    len(self.heap), len(self.store.hosts), len(self.store.urls),
                )
                if self.current_round % 5 == 0:
                    self.save_state()
                    self.write_summary()
            if self.heap and not (self.round_limit_reached or self.fetch_limit_reached or self.time_limit_reached):
                if self.cfg.max_rounds and self.current_round >= self.cfg.max_rounds:
                    self.round_limit_reached = True
                elif self.cfg.max_fetches and len(self.store.fetched) >= self.cfg.max_fetches:
                    self.fetch_limit_reached = True
                elif self._time_exhausted():
                    self.time_limit_reached = True
        finally:
            self._restore_active()

    # -- resume / state / summary ---------------------------------------------
    def _prepare_resume_queue(self) -> None:
        state_path = self.cfg.output_dir / "state.json"
        pending_count = 0
        if state_path.exists():
            try:
                state = json.loads(state_path.read_text(encoding="utf-8"))
                self.current_round = int(state.get("round", 0) or 0)
                for entry in state.get("pending", []) or []:
                    if not isinstance(entry, list) or len(entry) < 4:
                        continue
                    try:
                        prio, url, depth, parent = int(entry[0]), str(entry[1]), int(entry[2]), str(entry[3] or "")
                    except Exception:
                        continue
                    if self._valid_queue_url(url) and url not in self.store.fetched:
                        self._enqueue(url, depth, priority=prio, parent=parent or None)
                        pending_count += 1
            except Exception as exc:
                self.log.warning("could not load state.json: %s", exc)
        added = 0
        for url in sorted(self.store.urls):
            if url in self.store.fetched or url in self.queued:
                continue
            if self._valid_queue_url(url):
                self._enqueue(url, 0, priority=host_crawl_priority(url), parent=None)
                added += 1
        self.log.info("resume: round=%d state_pending=%d known_unfetched_added=%d queue=%d known_hosts=%d known_urls=%d fetched=%d",
                      self.current_round, pending_count, added, len(self.heap), len(self.store.hosts), len(self.store.urls), len(self.store.fetched))

    def _valid_queue_url(self, url: str) -> bool:
        if not url or not is_fetchable_url(url):
            return False
        n = normalize_url(url, domain=self.domain)
        return bool(n)

    def save_state(self) -> None:
        self._restore_active()
        pending = [[prio, url, depth, parent] for prio, seq, url, depth, parent in sorted(self.heap)]
        state = {
            "tool": TOOL_NAME, "version": __version__, "domain": self.domain,
            "saved_at": utcnow(), "round": self.current_round,
            "pending": pending, "queue_pending": len(pending),
            "fetched_unique": len(self.store.fetched),
        }
        self._atomic_write(self.cfg.output_dir / "state.json", json.dumps(state, ensure_ascii=False, indent=1))

    def _atomic_write(self, path: Path, text: str) -> None:
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, path)
        except OSError as exc:
            self.log.debug("atomic write failed for %s: %s", path, exc)
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    def _sources_for_summary(self) -> list[dict[str, Any]]:
        latest: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        p = self.cfg.output_dir / "sources_status.tsv"
        if p.exists():
            try:
                with p.open("r", encoding="utf-8", errors="replace") as fh:
                    for lineno, ln in enumerate(fh):
                        cols = ln.rstrip("\n").split("\t")
                        if lineno == 0 and cols and cols[0] == "source":
                            continue
                        if len(cols) < 7:
                            continue
                        src = cols[0]
                        try:
                            fh_n, fu_n, nh_n, nu_n = int(cols[2]), int(cols[3]), int(cols[4]), int(cols[5])
                        except ValueError:
                            fh_n = fu_n = nh_n = nu_n = 0
                        try:
                            el = float(cols[6])
                        except ValueError:
                            el = 0.0
                        if src not in latest:
                            order.append(src)
                        latest[src] = {
                            "source": src, "status": cols[1], "found_hosts": fh_n,
                            "found_urls": fu_n, "new_hosts": nh_n, "new_urls": nu_n,
                            "elapsed": el, "note": cols[7] if len(cols) > 7 else "",
                        }
            except OSError:
                pass
        for rec in self.source_records:
            if rec["source"] not in latest:
                order.append(rec["source"])
            latest[rec["source"]] = rec
        return [latest[s] for s in order]

    def build_summary(self) -> dict[str, Any]:
        counts = self.store.counts()
        sources = self._sources_for_summary()
        elapsed = round(time.monotonic() - self.t0, 2)
        return {
            "tool": TOOL_NAME, "version": __version__, "domain": self.domain,
            "scope": [self.domain, f"*.{self.domain}"],
            "output_dir": str(self.cfg.output_dir),
            "started_at": self.started_at, "updated_at": utcnow(), "elapsed_seconds": elapsed,
            "counts": counts,
            "http_status_counts": self.store.status_counts(),
            "crawl": {
                "rounds_completed": self.current_round,
                "max_rounds": self.cfg.max_rounds,
                "max_fetches": self.cfg.max_fetches,
                "queue_pending": len(self.heap),
                "queue_empty": len(self.heap) == 0,
                "round_limit_reached": self.round_limit_reached,
                "fetch_limit_reached": self.fetch_limit_reached,
                "time_limit_reached": self.time_limit_reached,
                "no_crawl": self.cfg.no_crawl or bool(self.cfg.only_sources),
                "no_sources": self.cfg.no_sources,
                "resume": self.cfg.resume,
                "sources_skipped_on_resume": self.sources_skipped_resume,
            },
            "sources": sources,
        }

    def write_summary(self) -> None:
        summary = self.build_summary()
        try:
            self._atomic_write(self.cfg.output_dir / "summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
            c = summary["counts"]
            lines = [
                f"{TOOL_NAME} {__version__} summary",
                f"Domain:      {self.domain} (scope: {self.domain}, *.{self.domain})",
                f"Output:      {self.cfg.output_dir}",
                f"Updated:     {summary['updated_at']}  elapsed={summary['elapsed_seconds']}s",
                "",
                f"Subdomains:      {c['subdomains']}",
                f"URLs:            {c['urls']}",
                f"Endpoints:       {c['endpoints']}",
                f"API endpoints:   {c['api_endpoints']}",
                f"JS files:        {c['js_files']}",
                f"Files:           {c['files']}",
                f"Live URLs:       {c['live_urls']}",
                f"Fetched unique:  {c['fetched_unique']}",
                f"Findings:        {c['findings']}",
                "",
                f"Crawl: round {self.current_round}/{self.cfg.max_rounds or 'unlimited'}, "
                f"fetch cap {self.cfg.max_fetches or 'unlimited'}, pending {len(self.heap)}",
                f"Limits reached: rounds={self.round_limit_reached} fetches={self.fetch_limit_reached} time={self.time_limit_reached}",
                "HTTP status counts: " + (", ".join(f"{k}={v}" for k, v in summary["http_status_counts"].items()) or "none"),
                "",
                "Sources (latest status per source):",
            ]
            for rec in summary["sources"]:
                lines.append(f"  {rec['source']:<20} {rec['status']:<12} hosts={rec['found_hosts']:<6} urls={rec['found_urls']:<6} {rec['note'][:120]}")
            self._atomic_write(self.cfg.output_dir / "summary.txt", "\n".join(lines) + "\n")
        except Exception as exc:
            self.log.debug("summary write error: %s", exc)

    async def run(self) -> None:
        self._setup_logging()
        self.log.info("deepfind %s starting for %s -> %s (resume=%s, crawl=%s)", __version__, self.domain, self.cfg.output_dir, self.cfg.resume, not (self.cfg.no_crawl or self.cfg.only_sources))
        write_dorks_and_portals(self.cfg.output_dir, self.domain)
        self.emit_host(self.domain, "target", parent=None, queue_root=True)
        load_seed_file(self, self.cfg.seed_file)
        await self._open_session()
        try:
            if self.cfg.resume:
                self._prepare_resume_queue()
                if not self.cfg.rerun_sources:
                    self.sources_skipped_resume = True
                    self.log.info("resume: skipping passive sources (pass --rerun-sources to run them again)")
            if self.cfg.no_sources:
                self.log.info("passive sources skipped (--no-sources)")
            elif not self.sources_skipped_resume:
                if self.deadline is not None:
                    remaining = self.deadline - time.monotonic()
                    if remaining <= 0:
                        self.time_limit_reached = True
                    else:
                        try:
                            await asyncio.wait_for(self.run_sources(), timeout=remaining)
                        except asyncio.TimeoutError:
                            self.time_limit_reached = True
                            self.log.warning("time limit reached during source phase")
                else:
                    await self.run_sources()
            self.write_summary()
            if self.cfg.no_crawl or self.cfg.only_sources:
                self.log.info("crawl skipped (no-crawl/only-sources)")
            elif self.time_limit_reached:
                self.log.warning("crawl skipped because time limit was reached")
            else:
                await self.crawl()
        finally:
            self._restore_active()
            if self.session is not None:
                try:
                    await self.session.close()
                except Exception:
                    pass
            self.save_state()
            self.write_summary()
            counts = self.store.counts()
            self.log.info("finished: subdomains=%d urls=%d endpoints=%d api=%d js=%d files=%d live=%d fetched=%d pending=%d",
                          counts["subdomains"], counts["urls"], counts["endpoints"], counts["api_endpoints"],
                          counts["js_files"], counts["files"], counts["live_urls"], counts["fetched_unique"], len(self.heap))
            self.store.close()


# ---------------------------------------------------------------------------
# Dorks and manual portal generation
# ---------------------------------------------------------------------------

def build_dork_sections(domain: str) -> list[tuple[str, list[str]]]:
    d = domain
    return [
        ("prompt / core dorks", [
            f"site:*.{d} -site:www.{d}",
            f"site:*.*.{d}",
            f"site:{d} inurl:dev | inurl:staging | inurl:test",
            f'"{d}" -site:{d}',
            f'site:crt.sh "{d}"',
            f'site:urlscan.io "{d}"',
            f'site:web.archive.org "{d}"',
            f"site:{d} inurl:old | inurl:v1 | inurl:legacy",
            f"site:{d} ext:php | ext:aspx | ext:jsp",
            f"site:{d} inurl:api | inurl:swagger",
            f'site:pastebin.com "{d}"',
            f'site:github.com "{d}"',
        ]),
        ("subdomains / environments", [
            f"site:*.{d} inurl:admin | inurl:portal | inurl:dashboard",
            f"site:*.{d} inurl:uat | inurl:qa | inurl:preprod | inurl:sandbox | inurl:internal",
            f"site:*.{d} inurl:intranet | inurl:proxy | inurl:vpn | inurl:remote",
            f"site:*.{d} inurl:stage | inurl:stg | inurl:prod | inurl:nonprod",
            f"site:*.{d} inurl:jenkins | inurl:gitlab | inurl:jira | inurl:confluence | inurl:kibana | inurl:grafana",
            f"site:*.{d} inurl:owa | inurl:autodiscover | inurl:exchange | inurl:citrix | inurl:rdweb",
        ]),
        ("APIs / endpoints / sensitive files", [
            f"site:*.{d} inurl:graphql | inurl:swagger-ui | inurl:openapi.json | inurl:api-docs",
            f"site:*.{d} inurl:actuator | inurl:health | inurl:metrics | inurl:debug | inurl:server-status",
            f"site:*.{d} inurl:backup | inurl:config | inurl:.env | inurl:.git | inurl:phpinfo",
            f"site:*.{d} ext:env | ext:yml | ext:yaml | ext:json | ext:bak | ext:old | ext:sql | ext:log",
            f"site:*.{d} ext:php | ext:asp | ext:aspx | ext:jsp | ext:cfm | ext:do | ext:action",
            f"site:*.{d} inurl:robots.txt | inurl:sitemap.xml | inurl:.well-known",
            f"site:*.{d} inurl:redirect | inurl:callback | inurl:return | inurl:webhook",
            f"site:*.{d} inurl:uploads | inurl:files | inurl:assets | inurl:download",
            f"site:*.{d} inurl:s3 | inurl:storage | inurl:cdn | inurl:bucket",
            f"site:*.{d} inurl:wp-admin | inurl:wp-content | inurl:wp-json",
        ]),
        ("indexes / secrets / code / pastes", [
            f'site:*.{d} intitle:"Index of /" | intitle:"index of"',
            f'site:*.{d} intext:"api_key" | intext:"apikey" | intext:"password" | intext:"secret"',
            f'"{d}" "AKIA" | "ASIA" | "xoxb" | "ghp_" | "Bearer "',
            f'site:*.{d} filetype:pdf | filetype:xls | filetype:xlsx | filetype:csv | filetype:sql | filetype:log',
            f'site:grep.app "{d}"',
            f'site:gitlab.com "{d}"',
            f'site:sourcegraph.com "{d}"',
            f'site:postman.com "{d}"',
            f'site:swaggerhub.com "{d}"',
            f'site:pastebin.com "*.{d}" | site:rentry.co "*.{d}" | site:ghostbin.com "*.{d}"',
            f'site:urlscan.io "*.{d}"',
            f'site:github.com "*.{d}"',
            f'site:censys.io "{d}" | site:shodan.io "{d}" | site:virustotal.com "{d}"',
        ]),
        ("search-engine index discovery", [
            'intitle:"awesome" "subdomain enumeration" site:github.com',
            '"passive sources" subdomain "API key" site:github.com',
            '"web archive" "CDX API" national library',
            '"memento" "timemap" web archive',
            '"certificate transparency" search tool',
            '"passive DNS" free lookup',
            '"subdomain center" "cyberatlas" "dnsrift"',
            '"Common Crawl" index API subdomains',
        ]),
    ]


def build_portal_entries(domain: str) -> list[tuple[str, str, str, str]]:
    d = domain
    apex = guess_registrable_domain(d)
    enc = quote(d, safe="")
    fofa_q = base64.b64encode(f'domain="{d}"'.encode()).decode()
    entries: list[tuple[str, str, str, str]] = [
        # category, name, url, access note
        ("Subdomain discovery", "crt.sh", f"https://crt.sh/?q=%25.{d}", "keyless API used live"),
        ("Subdomain discovery", "crt.sh JSON", f"https://crt.sh/?q=%25.{d}&output=json", "browser JSON"),
        ("Subdomain discovery", "Cert Spotter", f"https://certspotter.com/?domain={d}", "keyless API used live; UI"),
        ("Subdomain discovery", "crt.name", f"https://crt.name/?apex={apex}", "keyless API used live; UI"),
        ("Subdomain discovery", "DNSRift", f"https://dnsrift.net/?domain={d}", "keyless API used live; optional key"),
        ("Subdomain discovery", "Subdomain Center", f"https://api.subdomain.center/?domain={d}", "keyless API used live"),
        ("Subdomain discovery", "CyberAtlas Finder", f"https://cyberatlas.ai/finder?pattern=*.{d}", "keyless API used live; optional key"),
        ("Subdomain discovery", "Domainee", "https://domainee.dev/", "keyless API used live; UI"),
        ("Subdomain discovery", "HackerTarget hostsearch", f"https://api.hackertarget.com/hostsearch/?q={d}", "keyless API used live (quota)"),
        ("Subdomain discovery", "RapidDNS", f"https://rapiddns.io/subdomain/{d}?full=1", "HTML scraped live"),
        ("Subdomain discovery", "Robtex", f"https://www.robtex.com/dns-lookup/{d}", "keyless PDNS API used live; UI"),
        ("Subdomain discovery", "Kaeferjaeger SNI/IP ranges", "https://kaeferjaeger.gay/?dir=sni-ip-ranges", "keyless SNI-range dumps streamed live"),
        ("Subdomain discovery", "DNSDumpster", "https://dnsdumpster.com/", "manual browser portal"),
        ("Subdomain discovery", "SecurityTrails", f"https://securitytrails.com/domain/{d}/dns", "optional SECURITYTRAILS_API_KEY; UI"),
        ("Subdomain discovery", "VirusTotal", f"https://www.virustotal.com/gui/domain/{d}/relations", "optional VIRUSTOTAL_API_KEY; UI"),
        ("Subdomain discovery", "Shodan", f"https://www.shodan.io/domain/{d}", "optional SHODAN_API_KEY; UI"),
        ("Subdomain discovery", "Censys", f"https://platform.censys.io/search?q=host.services.cert.names%3A%22{d}%22", "optional CENSYS_PAT; UI"),
        ("Subdomain discovery", "Netlas", f"https://app.netlas.io/domains/?q=domain%3A*.{d}", "optional NETLAS_API_KEY; UI"),
        ("Subdomain discovery", "FullHunt", f"https://fullhunt.io/domain/{d}/subdomains", "optional FULLHUNT_API_KEY; UI"),
        ("Subdomain discovery", "LeakIX", f"https://leakix.net/domain/{d}", "optional LEAKIX_API_KEY; UI"),
        ("Subdomain discovery", "Merklemap", f"https://www.merklemap.com/search?query=*.{d}", "optional MERKLEMAP_API_KEY; UI"),
        ("Subdomain discovery", "AlienVault OTX", f"https://otx.alienvault.com/indicator/domain/{d}", "optional OTX_API_KEY; UI"),
        ("Subdomain discovery", "ThreatMiner", f"https://www.threatminer.org/domain.php?q={d}", "manual browser portal"),
        ("Subdomain discovery", "ViewDNS", f"https://viewdns.info/subdomainfinder/?domain={d}", "manual browser portal"),
        ("Subdomain discovery", "DNSlytics", f"https://dnslytics.com/domain/{d}", "manual browser portal"),
        ("Subdomain discovery", "Validin", "https://app.validin.com/", "paid/manual portal"),
        ("Subdomain discovery", "Chaos", f"https://chaos.projectdiscovery.io/#/{d}", "optional CHAOS_API_KEY; UI"),
        ("Subdomain discovery", "FOFA", f"https://fofa.info/result?qbase64={quote(fofa_q, safe='')}", "optional FOFA_EMAIL + FOFA_KEY; UI"),
        ("Subdomain discovery", "ZoomEye", f"https://www.zoomeye.org/searchResult?q=site%3A%22{d}%22", "optional ZOOMEYE_API_KEY; UI"),
        ("Subdomain discovery", "Hunter.how", f"https://hunter.how/search?query=domain%3D%22{d}%22", "optional HUNTERHOW_API_KEY; UI"),
        ("Subdomain discovery", "URLScan", f"https://urlscan.io/domain/{d}", "optional URLSCAN_API_KEY; UI"),
        ("Subdomain discovery", "CIRCL Passive DNS", "https://www.circl.lu/pdns/query", "paid/registered portal"),
        ("Subdomain discovery", "Farsight DNSDB", "https://www.farsightsecurity.com/solutions/dnsdb/", "paid/manual portal"),
        ("Web archives", "Wayback Machine", f"https://web.archive.org/web/*/{d}/*", "keyless CDX API used live; UI"),
        ("Web archives", "Wayback CDX API", f"https://web.archive.org/cdx/search/cdx?url=*.{d}/*&output=json&collapse=urlkey&filter=statuscode:200&limit=5000", "browser JSON"),
        ("Web archives", "Arquivo.pt", f"https://arquivo.pt/wayback/cdx?url={d}&matchType=domain&output=json&fields=url,timestamp,status&filter=status:200&limit=2000", "keyless API used live; UI"),
        ("Web archives", "Common Crawl index", f"https://index.commoncrawl.org/CC-MAIN-2026-47-index?url=*.{d}&output=json&filter=status:200", "keyless API used live; UI"),
        ("Web archives", "Common Crawl", "https://commoncrawl.org/", "manual portal"),
        ("Web archives", "UK Web Archive", f"https://www.webarchive.org.uk/ukwa/search?q={d}", "manual browser portal"),
        ("Web archives", "Archive-It", f"https://archive-it.org/explore?q={d}", "manual browser portal"),
        ("Web archives", "Memento TimeTravel", f"http://timetravel.mementoweb.org/timemap/link/https://{d}/", "manual browser/API"),
        ("Web archives", "Library of Congress", f"https://www.loc.gov/search/?q={d}", "manual browser portal"),
        ("Web archives", "Trove", f"https://trove.nla.gov.au/search?keyword={d}", "manual browser portal"),
        ("Web archives", "archive.today", f"https://archive.ph/https://{d}", "manual browser portal"),
        ("Web archives", "ReplayWeb.page", "https://replayweb.page/", "manual WARC replay tool"),
        ("Certificates / DNS / WHOIS", "ICANN lookup", f"https://lookup.icann.org/en/lookup?name={d}", "manual browser portal"),
        ("Certificates / DNS / WHOIS", "who.is", f"https://who.is/whois/{d}", "manual browser portal"),
        ("Certificates / DNS / WHOIS", "MXToolbox DNS", f"https://mxtoolbox.com/SuperTool.aspx?action=dns:{d}", "manual browser portal"),
        ("Certificates / DNS / WHOIS", "DNSDumpster", "https://dnsdumpster.com/", "manual browser portal"),
        ("Certificates / DNS / WHOIS", "HackerTarget AXFR", f"https://api.hackertarget.com/zonetransfer/?q={d}", "keyless API used live"),
        ("Certificates / DNS / WHOIS", "HackerTarget DNS", f"https://api.hackertarget.com/dnslookup/?q={d}", "manual browser/API"),
        ("Certificates / DNS / WHOIS", "Google CT", "https://transparencyreport.google.com/https/certificates", "manual browser portal"),
        ("Certificates / DNS / WHOIS", "SSLMate Cert Spotter", "https://sslmate.com/certspotter/", "manual/API portal"),
        ("Code / paste / repositories", "GitHub code search", f"https://github.com/search?q=%22{d}%22&type=code", "optional GITHUB_TOKEN for API; UI"),
        ("Code / paste / repositories", "GitLab search", f"https://gitlab.com/search?search={d}&scope=blobs", "manual browser portal"),
        ("Code / paste / repositories", "grep.app", f"https://grep.app/search?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "Sourcegraph", f"https://sourcegraph.com/search?q=context:global+{enc}&patternType=literal", "manual browser portal"),
        ("Code / paste / repositories", "Searchcode", f"https://searchcode.com/?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "PublicWWW", f"https://publicwww.com/websites/%22{d}%22/", "manual browser portal"),
        ("Code / paste / repositories", "Postman", f"https://www.postman.com/search?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "SwaggerHub", f"https://app.swaggerhub.com/search?query={d}", "manual browser portal"),
        ("Code / paste / repositories", "BeVigil", "https://bevigil.com/", "paid/manual portal"),
        ("Code / paste / repositories", "npm search", f"https://www.npmjs.com/search?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "PyPI search", f"https://pypi.org/search/?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "Docker Hub", f"https://hub.docker.com/search?q={d}", "manual browser portal"),
        ("Code / paste / repositories", "Intelligence X", f"https://intelx.io/?s={d}", "paid/manual portal"),
        ("Code / paste / repositories", "psbdmp", "https://psbdmp.ws/", "manual browser portal"),
        ("Code / paste / repositories", "Pastebin via Google dork", "https://www.google.com/search?q=" + quote_plus(f'site:pastebin.com "{d}"'), "search-engine dork link"),
        ("Search / dorks", "Google", "https://www.google.com/search?q=" + quote_plus(f"site:*.{d}"), "manual search / optional SERPER or SEARCHAPI key"),
        ("Search / dorks", "Bing", "https://www.bing.com/search?q=" + quote_plus(f"site:*.{d}"), "manual search"),
        ("Search / dorks", "DuckDuckGo", "https://duckduckgo.com/html/?q=" + quote_plus(f"site:*.{d}"), "manual search"),
        ("Search / dorks", "Brave Search", "https://search.brave.com/search?q=" + quote_plus(f"site:*.{d}"), "manual search / optional BRAVE_API_KEY"),
        ("Search / dorks", "Yandex", "https://yandex.com/search/?text=" + quote_plus(f"site:*.{d}"), "manual search"),
        ("Search / dorks", "Mojeek", "https://www.mojeek.com/search?q=" + quote_plus(f"site:*.{d}"), "manual search"),
        ("Threat intelligence", "AlienVault OTX", f"https://otx.alienvault.com/indicator/domain/{d}", "optional OTX_API_KEY; UI"),
        ("Threat intelligence", "URLScan", f"https://urlscan.io/domain/{d}", "optional URLSCAN_API_KEY; UI"),
        ("Threat intelligence", "VirusTotal", f"https://www.virustotal.com/gui/domain/{d}", "optional VIRUSTOTAL_API_KEY; UI"),
        ("Threat intelligence", "Hybrid Analysis", f"https://www.hybrid-analysis.com/search?query={d}", "manual browser portal"),
        ("Threat intelligence", "URLhaus", f"https://urlhaus.abuse.ch/browse.php?search={d}", "manual browser portal"),
        ("Threat intelligence", "MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search={d}", "manual browser portal"),
        ("Threat intelligence", "GreyNoise Viz", "https://viz.greynoise.io/", "manual/paid portal"),
        ("Threat intelligence", "Any.Run", "https://app.any.run/", "manual/paid portal"),
        ("Cloud / attack surface", "GrayhatWarfare", "https://buckets.grayhatwarfare.com/", "paid/manual portal"),
        ("Cloud / attack surface", "Shodan", f"https://www.shodan.io/domain/{d}", "optional SHODAN_API_KEY; UI"),
        ("Cloud / attack surface", "Censys", f"https://platform.censys.io/search?q=host.services.cert.names%3A%22{d}%22", "optional CENSYS_PAT; UI"),
        ("Cloud / attack surface", "LeakIX", f"https://leakix.net/domain/{d}", "optional LEAKIX_API_KEY; UI"),
        ("Cloud / attack surface", "FOFA", f"https://fofa.info/result?qbase64={quote(fofa_q, safe='')}", "optional FOFA_EMAIL + FOFA_KEY; UI"),
        ("Cloud / attack surface", "ZoomEye", f"https://www.zoomeye.org/searchResult?q=site%3A%22{d}%22", "optional ZOOMEYE_API_KEY; UI"),
        ("Cloud / attack surface", "PublicWWW", f"https://publicwww.com/websites/%22{d}%22/", "manual browser portal"),
        ("Cloud / attack surface", "Wappalyzer", f"https://www.wappalyzer.com/lookup/{d}/", "manual browser portal"),
        ("WARC / recon tools", "Common Crawl", "https://commoncrawl.org/", "open dataset / keyless index"),
        ("WARC / recon tools", "ReplayWeb.page", "https://replayweb.page/", "WARC replay in browser"),
        ("WARC / recon tools", "warcio", "https://github.com/internetarchive/warcio", "WARC parsing library"),
        ("WARC / recon tools", "warcprox", "https://github.com/internetarchive/warcprox", "WARC archiving proxy"),
        ("WARC / recon tools", "Axiom", "https://github.com/pry0cc/axiom", "distributed recon framework"),
        ("WARC / recon tools", "ProjectDiscovery", "https://github.com/projectdiscovery", "subfinder, httpx, katana, dnsx, nuclei"),
        ("WARC / recon tools", "OWASP Amass", "https://github.com/owasp-amass/amass", "passive/active attack-surface mapping"),
        ("WARC / recon tools", "gau", "https://github.com/lc/gau", "fetch known URLs from archives"),
        ("WARC / recon tools", "waybackurls", "https://github.com/tomnomnom/waybackurls", "Wayback URL extraction"),
        ("WARC / recon tools", "theHarvester", "https://github.com/laramies/theHarvester", "OSINT / subdomain collection"),
        ("WARC / recon tools", "SpiderFoot", "https://github.com/smicallef/spiderfoot", "OSINT automation"),
        ("WARC / recon tools", "sn0int", "https://github.com/kpcyrd/sn0int", "semi-automatic OSINT framework"),
    ]
    # Deduplicate identical URLs while keeping first occurrence.
    seen: set[str] = set()
    out: list[tuple[str, str, str, str]] = []
    for cat, name, url, note in entries:
        if url in seen:
            continue
        seen.add(url)
        out.append((cat, name, url, note))
    return out


def write_dorks_and_portals(out_dir: Path, domain: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    sections = build_dork_sections(domain)
    lines = [
        f"# deepfind dorks for {domain}",
        "# Generated automatically. Dorks are not sent anywhere unless a search API key is configured.",
        "# Each non-comment line below is a ready-to-paste search query.",
        "",
    ]
    for title, queries in sections:
        lines.append(f"# --- {title} ---")
        lines.extend(queries)
        lines.append("")
    core = sections[0][1]
    lines.append("# --- clickable search links for core dorks ---")
    for q in core:
        qq = quote_plus(q)
        lines.append(f"# {q}")
        lines.append(f"#   google: https://www.google.com/search?q={qq}")
        lines.append(f"#   bing:   https://www.bing.com/search?q={qq}")
        lines.append(f"#   ddg:    https://duckduckgo.com/html/?q={qq}")
        lines.append(f"#   brave:  https://search.brave.com/search?q={qq}")
    (out_dir / "dorks.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    entries = build_portal_entries(domain)
    md = [
        f"# Manual / browser recon portals for `{domain}`",
        "",
        "`deepfind` queries the keyless and configured-key APIs directly. The portals below either require a browser/login, are paid, or are useful for manual follow-up. Links are generated with the target substituted where the site supports it.",
        "",
        "| Category | Source | Link | Access / status |",
        "|---|---|---|---|",
    ]
    txt_lines = [
        f"# deepfind manual portals for {domain}",
        "# Keyless/optional-key APIs are already queried by deepfind.py; these links are for browser-only, login-gated, paid, or follow-up checks.",
        "",
    ]
    last_cat = None
    for cat, name, url, note in entries:
        md.append(f"| {cat} | {name} | <{url}> | {note} |")
        if cat != last_cat:
            txt_lines.append(f"# --- {cat} ---")
            last_cat = cat
        txt_lines.append(url)
    txt_lines.append("")
    (out_dir / "portals.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (out_dir / "manual_portals.txt").write_text("\n".join(txt_lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Seed loading, CLI and entry point
# ---------------------------------------------------------------------------

def load_env_file(path: str) -> bool:
    p = Path(path).expanduser()
    if not p.is_file():
        return False
    try:
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip("\"'")
            if k and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                os.environ.setdefault(k, v)
        return True
    except OSError:
        return False


def load_seed_file(engine: DeepFind, seed_file: Optional[str]) -> None:
    if not seed_file:
        return
    p = Path(seed_file).expanduser()
    if not p.is_file():
        engine.log.warning("seed file not found: %s (continuing without it)", seed_file)
        return
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        engine.log.warning("could not read seed file %s: %s (continuing without it)", seed_file, exc)
        return
    hosts = urls = skipped = 0
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "://" in line or line.startswith("//"):
            if engine.emit_url(line, "seed", depth=0, priority=0):
                urls += 1
            else:
                skipped += 1
            continue
        token = re.split(r"[\s,]+", line)[0]
        if not token:
            continue
        h = normalize_host(token, engine.domain)
        if h:
            if engine.emit_host(h, "seed"):
                hosts += 1
        else:
            skipped += 1
    engine.log.info("seed file %s: hosts=%d urls=%d out-of-scope/invalid/duplicate=%d", p, hosts, urls, skipped)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="deepfind.py",
        description="Deep scope-strict passive recon + live crawling (no brute force, no guessed paths).",
        usage="%(prog)s [SEED_FILE] DOMAIN [-o OUTPUT_DIR] [options]",
    )
    p.add_argument("paths", nargs="*", metavar="[SEED_FILE] DOMAIN", help="optional seed file followed by target domain (or just DOMAIN)")
    p.add_argument("-d", "--domain", help="target domain (alternative to positional DOMAIN)")
    p.add_argument("-o", "--output", default=None, help="output folder (default: deepfind_<domain>)")
    p.add_argument("--resume", action="store_true", help="load existing output files/state and resume pending crawl")
    p.add_argument("--rerun-sources", action="store_true", help="with --resume, run passive sources again")
    p.add_argument("--only-sources", default="", help="comma-separated source names to run (skips crawl)")
    p.add_argument("--no-crawl", action="store_true", help="passive sources + seed only; do not fetch target URLs")
    p.add_argument("--no-sources", action="store_true", help="skip passive source connectors (useful with a seed file for seed-only crawling)")
    p.add_argument("--max-rounds", type=int, default=500, help="maximum crawl rounds, 0 = unlimited (default 500)")
    p.add_argument("--max-fetches", type=int, default=15000, help="maximum unique URLs fetched, 0 = unlimited (default 15000)")
    p.add_argument("--max-urls-per-round", type=int, default=200, help="URLs fetched per round (default 200)")
    p.add_argument("--max-depth", type=int, default=8, help="maximum link depth from discovered roots/URLs (default 8)")
    p.add_argument("--max-links-per-page", type=int, default=4000, help="maximum URLs extracted per response (default 4000)")
    p.add_argument("--concurrency", type=int, default=20, help="global live-fetch concurrency (default 20)")
    p.add_argument("--per-host-concurrency", type=int, default=2, help="per-host live concurrency (default 2)")
    p.add_argument("--host-delay", type=float, default=0.2, help="minimum delay between requests to same host (default 0.2s)")
    p.add_argument("--timeout", type=float, default=20.0, help="per-request live timeout seconds (default 20)")
    p.add_argument("--source-timeout", type=float, default=45.0, help="per-request passive-source timeout seconds (default 45)")
    p.add_argument("--source-concurrency", type=int, default=5, help="passive sources run concurrently (default 5)")
    p.add_argument("--max-body-bytes", type=int, default=3_000_000, help="max live response body bytes parsed (default 3000000)")
    p.add_argument("--max-source-bytes", type=int, default=30_000_000, help="max passive API response bytes (default 30000000)")
    p.add_argument("--source-limit", type=int, default=20000, help="max results accepted per source (default 20000)")
    p.add_argument("--certspotter-pages", type=int, default=5, help="Cert Spotter pages (100 certs/page; default 5)")
    p.add_argument("--cyberatlas-pages", type=int, default=8, help="CyberAtlas pages of 1000 (default 8)")
    p.add_argument("--archive-limit", type=int, default=3000, help="Wayback CDX result limit (default 3000)")
    p.add_argument("--arquivo-limit", type=int, default=2000, help="Arquivo.pt result limit (default 2000)")
    p.add_argument("--cc-indexes", type=int, default=2, help="number of recent Common Crawl indexes (default 2)")
    p.add_argument("--cc-limit", type=int, default=2000, help="Common Crawl result limit per index (default 2000)")
    p.add_argument("--urlscan-results", type=int, default=40, help="with URLSCAN_API_KEY, max scan result payloads fetched (default 40)")
    p.add_argument("--no-wayback", action="store_true", help="disable Wayback CDX source")
    p.add_argument("--no-arquivo", action="store_true", help="disable Arquivo.pt source")
    p.add_argument("--no-commoncrawl", action="store_true", help="disable Common Crawl source")
    p.add_argument("--no-kaeferjaeger", action="store_true", help="disable Kaeferjaeger SNI-IP-ranges source")
    p.add_argument("--kaeferjaeger-providers", default="amazon,digitalocean,google,microsoft,oracle", help="comma-separated Kaeferjaeger providers or 'all' (default: amazon,digitalocean,google,microsoft,oracle)")
    p.add_argument("--kaeferjaeger-max-bytes", type=int, default=0, help="max bytes read per Kaeferjaeger provider file, 0 = full file (default 0)")
    p.add_argument("--time-limit", type=float, default=0.0, help="overall time budget seconds, 0 = unlimited")
    p.add_argument("--env-file", default=None, help="optional .env/keys file with KEY=VALUE lines (default: ./.env if present)")
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="User-Agent header for HTTP requests")
    p.add_argument("-v", "--verbose", action="store_true", help="verbose logging")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress console logs (run.log still written)")
    p.add_argument("--no-color", action="store_true", help="disable color output (output is plain text)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def parse_cli(argv: Optional[list[str]] = None) -> tuple[Config, argparse.ArgumentParser]:
    parser = build_parser()
    args = parser.parse_args(argv)
    paths = list(args.paths or [])
    seed_file: Optional[str] = None
    domain_raw: Optional[str] = None
    if args.domain:
        if len(paths) > 1:
            parser.error("with -d/--domain, at most one positional SEED_FILE may be given")
        seed_file = paths[0] if paths else None
        domain_raw = args.domain
    else:
        if len(paths) == 1:
            domain_raw = paths[0]
        elif len(paths) == 2:
            a_dom = normalize_domain(paths[0])
            b_dom = normalize_domain(paths[1])
            if a_dom and not b_dom:
                domain_raw, seed_file = paths[0], paths[1]
            else:
                seed_file, domain_raw = paths[0], paths[1]
        elif len(paths) == 0:
            parser.error("DOMAIN is required (usage: deepfind.py [SEED_FILE] DOMAIN -o OUTPUT)")
        else:
            parser.error("too many positional arguments; expected [SEED_FILE] DOMAIN")
    domain = normalize_domain(domain_raw or "")
    if not domain:
        parser.error(f"invalid target domain: {domain_raw!r}")
    env_file = args.env_file
    if env_file is None and Path(".env").is_file():
        env_file = ".env"
    if env_file and not load_env_file(env_file) and args.env_file:
        print(f"[deepfind] warning: env file not found: {env_file}", file=sys.stderr)
    out = Path(args.output).expanduser() if args.output else Path(f"deepfind_{domain.replace('.', '_')}")
    cfg = Config(
        domain=domain, seed_file=seed_file, output_dir=out,
        max_rounds=args.max_rounds, max_fetches=args.max_fetches,
        max_urls_per_round=args.max_urls_per_round, max_depth=args.max_depth,
        max_links_per_page=args.max_links_per_page, concurrency=args.concurrency,
        per_host_concurrency=args.per_host_concurrency, host_delay=args.host_delay,
        timeout=args.timeout, source_timeout=args.source_timeout,
        source_concurrency=args.source_concurrency, max_body_bytes=args.max_body_bytes,
        max_source_bytes=args.max_source_bytes, source_limit=args.source_limit,
        certspotter_pages=args.certspotter_pages, cyberatlas_pages=args.cyberatlas_pages,
        archive_limit=args.archive_limit, arquivo_limit=args.arquivo_limit,
        cc_indexes=args.cc_indexes, cc_limit=args.cc_limit,
        urlscan_results=args.urlscan_results, time_limit=args.time_limit,
        resume=args.resume, rerun_sources=args.rerun_sources, no_crawl=args.no_crawl,
        no_sources=args.no_sources,
        no_wayback=args.no_wayback, no_commoncrawl=args.no_commoncrawl,
        no_arquivo=args.no_arquivo, no_kaeferjaeger=args.no_kaeferjaeger,
        kaeferjaeger_providers=args.kaeferjaeger_providers,
        kaeferjaeger_max_bytes=args.kaeferjaeger_max_bytes,
        only_sources=args.only_sources,
        user_agent=args.user_agent, verbose=args.verbose, quiet=args.quiet,
        env_file=env_file,
    )
    return cfg, parser


def main(argv: Optional[list[str]] = None) -> int:
    cfg, _ = parse_cli(argv)
    try:
        engine = DeepFind(cfg)
    except Exception as exc:
        print(f"[deepfind] fatal: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    rc = 0
    try:
        asyncio.run(engine.run())
    except KeyboardInterrupt:
        rc = 130
        print(f"\n[deepfind] interrupted; partial results saved in {cfg.output_dir} (use --resume to continue)", file=sys.stderr)
    except Exception as exc:
        rc = 1
        print(f"[deepfind] fatal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        try:
            engine.log.exception("fatal error")
            engine.save_state()
            engine.write_summary()
            engine.store.close()
        except Exception:
            pass
    if rc == 0 and not cfg.quiet:
        try:
            c = engine.store.counts()
        except Exception:
            c = {}
        if c:
            print(
                f"[deepfind] done: {c.get('subdomains', 0)} subdomains, {c.get('urls', 0)} URLs, "
                f"{c.get('endpoints', 0)} endpoints, {c.get('live_urls', 0)} live; output: {cfg.output_dir}"
            )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
