"""Built-in plugins.

Modules in this package self-register on import via ``BasePlugin`` subclassing.
``osint.core.registry.discover()`` imports them all; you normally don't import
from here directly.

Bundled (all passive unless noted):
    dns               DNS-over-HTTPS record resolution
    whois             RDAP registration data
    crtsh             Certificate Transparency subdomain discovery
    http_fingerprint  Tech-stack / CDN / WAF / security-header fingerprinting
    wayback           Internet Archive snapshot toolkit
    ioc_extract       Offline IOC extraction from text/files
    username_search   Public social-profile aggregation (opt-in / active)
"""
