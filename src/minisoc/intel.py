"""IP enrichment (country, ASN, ISP) from the public ip-api.com service, cached in the database."""

import ipaddress
import logging
from datetime import timedelta

import requests

from minisoc.storage import IpInfo
lazy from minisoc.storage import IntelStore

API_URL = "http://ip-api.com/json/{ip}"
FIELDS = "status,message,country,as,isp"
CACHE_TTL = timedelta(days=7)

logger = logging.getLogger(__name__)


class IpIntel:
    def __init__(
        self, session: requests.Session | None = None, timeout: float = 5, ttl: timedelta = CACHE_TTL
    ) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout
        self.ttl = ttl

    def lookup(self, ip: str, cache: IntelStore) -> IpInfo | None:
        """Return cached or fresh intel for a public IP; None for private addresses or when the service fails."""
        if not ipaddress.ip_address(ip).is_global:
            return None
        cached = cache.get(ip, self.ttl)
        if cached is not None:
            return cached
        try:
            # shortcut: free ip-api.com is HTTP only and limited to 45 requests/min; use an HTTPS plan in production.
            response = self.session.get(API_URL.format(ip=ip), params={"fields": FIELDS}, timeout=self.timeout)
            response.raise_for_status()
            data = response.json()
        except requests.RequestException, ValueError:
            logger.warning("IP intel lookup failed for %s", ip)
            return None
        if data.get("status") != "success":
            return None
        info = IpInfo(ip, data.get("country", ""), data.get("as", ""), data.get("isp", ""))
        cache.save(info)
        return info
