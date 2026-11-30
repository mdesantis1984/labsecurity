"""A recording fake of the evidence HTTP client: routes in, captured requests out. Nothing here touches the network."""

from __future__ import annotations

from labsec import evidence
from labsec.evidence import HttpError, Response


class FakeHttp:
    """`routes` maps (METHOD, url) to a `Response`, an `HttpError` instance (raised) or a list of those (one per call)."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.requests: list[tuple[str, str, object]] = []
        self.options: list[dict] = []

    def request(self, method, url, *, json_body=None, want_json=True, want_text=False, follow_redirects=True, public_only=False, hop_ok=None, deadline=None):
        self.requests.append((method, url, json_body))
        self.options.append({"hop_ok": hop_ok, "deadline": deadline})
        route = self.routes.get((method, url))
        if route is None:
            raise HttpError(f"fake: no route for {method} {url}")
        if isinstance(route, list):
            route = route.pop(0) if len(route) > 1 else route[0]
        if isinstance(route, Exception):
            raise route
        return route

    def urls(self):
        return [url for _, url, _ in self.requests]


def kev_feed(*cves, count=None):
    rows = [{"cveID": c, "vendorProject": "x", "product": "y"} for c in cves]
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.11.27",
        "dateReleased": "2026-11-27T18:03:12.5733Z",
        "count": len(rows) if count is None else count,
        "vulnerabilities": rows,
    }


def epss_body(**scores):
    """epss_body(CVE_2021_44228=0.9) -> FIRST API response; keys use `_` for `-`."""
    data = [
        {"cve": k.replace("_", "-"), "epss": f"{v:.9f}", "percentile": "0.500000000", "date": "2026-11-29"}
        for k, v in scores.items()
    ]
    return {"status": "OK", "status-code": 200, "version": "1.0", "access": "public", "total": len(data), "offset": 0, "limit": 100, "data": data}


def osv_record(ident, name, versions, aliases=()):
    return {
        "id": ident,
        "aliases": list(aliases),
        "affected": [
            {"package": {"name": name, "ecosystem": "Maven"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}], "versions": list(versions)}
        ],
    }


def ok(payload=None, status=200):
    return Response(status, payload)


def clean_evidence(routes=None, **kwargs):
    """An `Evidence` over a fake HTTP and no cache: every check that needs no network passes."""
    kwargs.setdefault("offline", False)
    return evidence.Evidence(http=FakeHttp(routes), cache=evidence.FeedCache(None), **kwargs)
