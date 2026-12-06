"""IP enrichment (country, ASN, ISP) from the public ip-api.com service, cached in SQLite."""

import ipaddress
import logging
from datetime import timedelta
lazy import sqlite3

import requests

from minisoc.storage import IntelStore, Row

API_URL = "http://ip-api.com/json/{ip}"
FIELDS = "status,message,country,as,isp"
CACHE_TTL = timedelta(days=7)

logger = logging.getLogger(__name__)


def lookup(connection: sqlite3.Connection, ip: str, timeout: float = 5) -> Row | None:
    """Return cached or fresh intel for a public IP; None for private addresses or when the service fails."""
    if not ipaddress.ip_address(ip).is_global:
        return None
    store = IntelStore(connection)
    cached = store.get(ip, CACHE_TTL)
    if cached is not None:
        return cached
    try:
        # shortcut: free ip-api.com is HTTP only and limited to 45 requests/min; use an HTTPS plan in production.
        response = requests.get(API_URL.format(ip=ip), params={"fields": FIELDS}, timeout=timeout)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException, ValueError:
        logger.warning("IP intel lookup failed for %s", ip)
        return None
    if data.get("status") != "success":
        return None
    store.save(ip, data.get("country", ""), data.get("as", ""), data.get("isp", ""))
    return {"ip": ip, "country": data.get("country", ""), "asn": data.get("as", ""), "isp": data.get("isp", "")}
