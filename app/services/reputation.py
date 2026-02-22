"""
Service for checking IP reputation via OSINT sources
"""
import httpx
import socket
import asyncio
from typing import Dict, List, Optional
from app.core.config import settings


async def check_abuseipdb(ip: str) -> Dict:
    """
    Checks IP via AbuseIPDB API (placeholder if no key)
    
    Args:
        ip: IP address
        
    Returns:
        Dict: Reputation information
    """
    # If no API key - return placeholder
    if not settings.ABUSEIPDB_API_KEY:
        return {
            "available": False,
            "reports": 0,
            "usage_type": "unknown",
            "is_public": True
        }
    
    # If key exists, real request could be implemented
    # url = f"https://api.abuseipdb.com/api/v2/check"
    # headers = {"Key": settings.ABUSEIPDB_API_KEY}
    # params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""}
    
    return {
        "available": False,
        "reports": 0,
        "usage_type": "unknown",
        "is_public": True
    }


async def check_spamhaus_dnsbl(ip: str) -> bool:
    """
    Checks IP via Spamhaus DNSBL
    
    Args:
        ip: IP address
        
    Returns:
        bool: True if IP is blacklisted
    """
    try:
        # Reverse IP for DNSBL query
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.{settings.SPAMHAUS_DNSBL}"
        
        # DNS lookup with timeout
        try:
            loop = asyncio.get_event_loop()
            result = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, query),
                timeout=2.0
            )
            return True  # If resolves, it's blacklisted
        except (socket.gaierror, asyncio.TimeoutError):
            return False  # Doesn't resolve, not blacklisted
    except Exception:
        return False


async def check_blocklist_de(ip: str) -> bool:
    """
    Checks IP via Blocklist.de (DNSBL)
    
    Args:
        ip: IP address
        
    Returns:
        bool: True if IP is blacklisted
    """
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.bl.blocklist.de"
        
        try:
            loop = asyncio.get_event_loop()
            result = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, query),
                timeout=2.0
            )
            return True
        except (socket.gaierror, asyncio.TimeoutError):
            return False
    except Exception:
        return False


async def check_barracuda(ip: str) -> bool:
    """
    Checks IP via Barracuda Reputation Block List
    
    Args:
        ip: IP address
        
    Returns:
        bool: True if IP is blacklisted
    """
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.b.barracudacentral.org"
        
        try:
            loop = asyncio.get_event_loop()
            result = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, query),
                timeout=2.0
            )
            return True
        except (socket.gaierror, asyncio.TimeoutError):
            return False
    except Exception:
        return False


async def check_surbl(ip: str) -> bool:
    """
    Checks IP via SURBL (Spam URI Realtime Blocklists)
    
    Args:
        ip: IP address
        
    Returns:
        bool: True if IP is blacklisted
    """
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.multi.surbl.org"
        
        try:
            loop = asyncio.get_event_loop()
            result = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, query),
                timeout=2.0
            )
            return True
        except (socket.gaierror, asyncio.TimeoutError):
            return False
    except Exception:
        return False


async def check_dnsbl_generic(ip: str, dnsbl_host: str) -> bool:
    """Universal function for DNSBL check"""
    try:
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.{dnsbl_host}"
        loop = asyncio.get_event_loop()
        await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyname, query),
            timeout=1.5
        )
        return True
    except (socket.gaierror, asyncio.TimeoutError):
        return False
    except Exception:
        return False


async def check_tor_exit_nodes(ip: str) -> bool:
    """Checks for Tor exit node via official DNSBL"""
    return await check_dnsbl_generic(ip, "dnsel.torproject.org")


async def check_vpn_proxy_services(ip: str, geoip_data: Dict = None) -> Dict[str, bool]:
    """
    Checks for VPN/Proxy services via multiple sources
    
    Args:
        ip: IP address
        geoip_data: Data from geoip API (for additional check)
        
    Returns:
        Dict: Info about VPN/Proxy
    """
    result = {
        "is_vpn": False,
        "is_proxy": False,
        "is_datacenter": False
    }
    
    # Check via ip-api.com (if data available)
    if geoip_data:
        # ip-api.com returns proxy flag
        if geoip_data.get("proxy", False):
            result["is_proxy"] = True
        
        # Check for known VPN/Proxy providers by ISP/ASN
        isp = (geoip_data.get("isp", "") or "").lower()
        asn_name = (geoip_data.get("asn_name", "") or "").lower()
        org = (geoip_data.get("org", "") or "").lower()
        
        vpn_proxy_keywords = [
            "vpn", "proxy", "tor", "anonymizer", "anonymizing",
            "nordvpn", "expressvpn", "surfshark", "cyberghost",
            "private internet access", "pia", "hidemyass",
            "proxyserver", "proxyservice", "vpn service",
            "datacenter", "hosting", "cloud"
        ]
        
        combined_text = f"{isp} {asn_name} {org}"
        
        for keyword in vpn_proxy_keywords:
            if keyword in combined_text:
                if "vpn" in keyword or "vpn" in combined_text:
                    result["is_vpn"] = True
                if "proxy" in keyword or "proxy" in combined_text:
                    result["is_proxy"] = True
                break
    
    # Additional DNSBL check for known VPN services could be expanded here
    
    return result


async def get_reputation_data(ip: str, network_data: Dict = None) -> Dict:
    """
    Collects all IP reputation data
    
    Args:
        ip: IP address
        network_data: Network data (to determine is_datacenter)
        
    Returns:
        Dict: Complete reputation data
    """
    # Parallel checks (all at once)
    tasks = {
        "Spamhaus": check_dnsbl_generic(ip, settings.SPAMHAUS_DNSBL),
        "SpamCop": check_dnsbl_generic(ip, settings.SPAMCOP_DNSBL),
        "DroneBL": check_dnsbl_generic(ip, settings.DRONEBL_DNSBL),
        "SORBS": check_dnsbl_generic(ip, settings.SORBS_DNSBL),
        "Blocklist.de": check_dnsbl_generic(ip, settings.BLOCKLIST_DE_DNSBL),
        "Barracuda": check_dnsbl_generic(ip, settings.BARRACUDA_DNSBL),
        "FeodoTracker": check_dnsbl_generic(ip, settings.FEODO_DNSBL),
        "SSLBL": check_dnsbl_generic(ip, settings.SSLBL_DNSBL),
        "GreenSnow": check_dnsbl_generic(ip, settings.GREENSNOW_DNSBL),
        "StopForumSpam": check_dnsbl_generic(ip, settings.STOPFORUMSPAM_DNSBL),
        "SURBL": check_surbl(ip),
        "Tor": check_tor_exit_nodes(ip),
        "AbuseIPDB": check_abuseipdb(ip)
    }
    
    results = await asyncio.gather(*tasks.values(), return_exceptions=True)
    results_map = dict(zip(tasks.keys(), results))
    
    # Check VPN/Proxy using network_data
    vpn_proxy_result = await check_vpn_proxy_services(ip, network_data)
    
    # Collect blacklist sources
    blacklists = []
    for name, res in results_map.items():
        if name in ["Tor", "AbuseIPDB"]: continue
        if res is True:
            blacklists.append(name)
    
    # Determine connection type
    is_vpn = vpn_proxy_result.get("is_vpn", False)
    is_proxy = vpn_proxy_result.get("is_proxy", False)
    is_tor = results_map.get("Tor") is True
    
    # Process AbuseIPDB result
    abuse_data = results_map.get("AbuseIPDB")
    if isinstance(abuse_data, Exception) or not abuse_data:
        reports = 0
    else:
        reports = abuse_data.get("reports", 0)
    
    # Determine is_datacenter based on network_data
    is_datacenter = False
    if network_data:
        from app.services.geoip import is_datacenter_network
        asn = network_data.get("asn", "") or ""
        asn_name = network_data.get("asn_name", "") or ""
        isp = network_data.get("isp", "") or ""
        org = network_data.get("org", "") or ""
        geoip_hosting = network_data.get("type") == "hosting" or False
        
        is_datacenter = is_datacenter_network(asn, asn_name, isp, org, geoip_hosting)
    
    # If network_data not provided, use value from vpn_proxy_result
    if network_data is None:
        is_datacenter = vpn_proxy_result.get("is_datacenter", False) or False
    
    return {
        "is_vpn": is_vpn,
        "is_proxy": is_proxy,
        "is_tor": is_tor,
        "is_datacenter": is_datacenter,
        "reports": int(reports),
        "blacklists": blacklists
    }

