# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Cloudflare zone: what NOAH would create, what it left behind."""

from __future__ import annotations

import re

import requests

API = "https://api.cloudflare.com/client/v4"
TIMEOUT = 15
#: external-dns marks each record it owns with a TXT beside it
#: (txtPrefix and txtOwnerId, gitops/infrastructure/external-dns/).
_MARK = re.compile(r"(a|aaaa|cname|mx|txt)-edns\.(.+)")
_OWNER = "external-dns/owner=noah"


def _pages(token: str, path: str, per_page: int) -> list[dict]:
    found, page, pages = [], 1, 1
    while page <= pages:
        reply = requests.get(f"{API}/{path}", params={"per_page": per_page, "page": page},
                             headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT)
        if reply.status_code in (400, 401, 403):
            raise ValueError("Cloudflare refuses this token.")
        reply.raise_for_status()
        body = reply.json()
        found += body["result"]
        pages = body.get("result_info", {}).get("total_pages", 1)
        page += 1
    return found


def cloudflare_zones(token: str) -> dict[str, str]:
    """Domain name to zone ID, for the zones this token reaches."""
    zones = {z["name"]: z["id"] for z in _pages(token, "zones", 50)}
    if not zones:
        raise ValueError("The token works, but reaches no domain. It needs Zone:Read and DNS:Edit.")
    return zones


def read_records(token: str, domain: str) -> tuple[str, list[dict]]:
    """The zone ID of the domain, and every record of that zone."""
    zones = cloudflare_zones(token)
    zone = next((zones[name] for name in sorted(zones, key=len, reverse=True)
                 if domain == name or domain.endswith(f".{name}")), None)
    if not zone:
        raise ValueError(f"The token does not reach {domain}.")
    return zone, _pages(token, f"zones/{zone}/dns_records", 500)


def owned_records(records: list[dict], domain: str) -> list[dict]:
    """The records external-dns created for this domain, and its marks.

    Never one it does not mark as its own.
    """
    def inside(name: str) -> bool:
        return name == domain or name.endswith(f".{domain}")

    owned, marks = set(), []
    for record in records:
        mark = _MARK.fullmatch(record["name"]) if record["type"] == "TXT" else None
        if mark and inside(mark[2]) and _OWNER in record["content"]:
            owned.add((mark[1].upper(), mark[2]))
            marks.append(record)
    return [r for r in records if (r["type"], r["name"]) in owned
            # Site verifications and the like share the name of the SPF record.
            and not (r["type"] == "TXT" and r["name"] == domain and "v=spf1" not in r["content"])
            ] + marks


def delete_records(token: str, zone: str, records: list[dict]) -> None:
    """The marks go last (see owned_records): a failure half-way can be resumed."""
    for record in records:
        reply = requests.delete(f"{API}/zones/{zone}/dns_records/{record['id']}",
                                headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT)
        if reply.status_code != 404:
            reply.raise_for_status()
