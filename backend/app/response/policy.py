import ipaddress
from app.config import get_settings


def valid_block_target(ip_text: str, server_ips: set[str]) -> tuple[bool, str | None]:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False, "Target IP is not valid"
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False, "Loopback, unspecified and multicast addresses are protected"
    settings = get_settings()
    protected = settings.protected_ip_set | server_ips
    if ip_text in protected:
        return False, "Target IP is protected"
    return True, None
