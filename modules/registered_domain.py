"""Offline Public Suffix List aware registered-domain comparison."""
from __future__ import annotations

import ipaddress
from functools import lru_cache

try:
    import tldextract
except ImportError:  # The collection layer records comparison as unavailable in this case.
    tldextract = None


@lru_cache(maxsize=1)
def _extractor():
    if tldextract is None:
        return None
    # Avoid making an unrequested network connection during URL analysis. The
    # installed package ships a PSL snapshot and can be refreshed at install time.
    return tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def registered_domain(hostname: str) -> str | None:
    """Return the normalized registrable domain, or None when it cannot be determined."""
    try:
        host = str(ipaddress.ip_address(hostname))
        return host
    except ValueError:
        pass
    try:
        try:
            import idna
            host = idna.encode(hostname, uts46=True, std3_rules=True).decode("ascii").lower().rstrip(".")
        except ImportError:
            host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except ValueError:
        return None
    except (AttributeError, UnicodeError):
        return None
    extractor = _extractor()
    if extractor is None:
        return None
    result = extractor(host)
    if not result.domain or not result.suffix:
        return None
    return result.top_domain_under_public_suffix.encode("idna").decode("ascii").lower().rstrip(".")
