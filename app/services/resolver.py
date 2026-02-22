"""
Service for resolving domains into IP addresses
"""
import socket
import ipaddress
from typing import Optional
from urllib.parse import urlparse


def is_ip_address(target: str) -> bool:
    """
    Checks if a string is an IP address
    
    Args:
        target: String to check
        
    Returns:
        bool: True if it's an IP address
    """
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def extract_domain_from_url(url: str) -> Optional[str]:
    """
    Extracts domain from URL (http://example.com or https://example.com)
    
    Args:
        url: URL string
        
    Returns:
        Optional[str]: Domain or None if extraction failed
    """
    try:
        # Remove spaces
        url = url.strip()
        
        # If no protocol, add http:// for parsing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        # Parse URL
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        # If hostname exists and it's not an IP - return it
        if hostname and not is_ip_address(hostname):
            return hostname
        
        # If it's an IP in the URL - return IP
        if hostname and is_ip_address(hostname):
            return hostname
            
        return None
    except Exception:
        return None


async def resolve_domain(domain: str) -> Optional[str]:
    """
    Resolves domain to IP address (DNS lookup)
    
    Args:
        domain: Domain name
        
    Returns:
        Optional[str]: IP address or None if resolution failed
    """
    try:
        # Get the first IP from A record
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None
    except Exception:
        return None


async def get_ip_from_target(target: str) -> Optional[str]:
    """
    Obtains IP address from target (domain, IP, or URL)
    
    Args:
        target: Domain name, IP address, or URL (http://example.com, https://example.com)
        
    Returns:
        Optional[str]: IP address or None if obtaining failed
    """
    target = target.strip()
    
    # If it's already an IP - return as is
    if is_ip_address(target):
        return target
    
    # Check if it's a URL
    if target.startswith(('http://', 'https://')) or '://' in target:
        domain = extract_domain_from_url(target)
        if domain:
            # If extracted domain is an IP, return it
            if is_ip_address(domain):
                return domain
            # Otherwise resolve domain
            return await resolve_domain(domain)
        return None
    
    # Otherwise try resolving as domain
    return await resolve_domain(target)

