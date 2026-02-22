"""
Service for obtaining geolocation and network information about an IP
"""
import httpx
import re
from typing import Dict, Optional
from app.core.config import settings


def classify_network_type(asn: str, asn_name: str, isp: str, org: str, geoip_hosting: bool = False, geoip_proxy: bool = False, geoip_mobile: bool = False) -> str:
    """
    Classifies the network type based on ASN, ISP, and other data
    
    Args:
        asn: ASN number
        asn_name: ASN name
        isp: ISP provider
        org: Organization
        geoip_hosting: Hosting flag from geoip API
        geoip_proxy: Proxy flag from geoip API
        geoip_mobile: Mobile flag from geoip API
        
    Returns:
        str: Network type (hosting, residential, mobile, proxy, tor, unknown)
    """
    # Collect all strings for analysis
    text_to_check = f"{asn} {asn_name} {isp} {org}".lower()
    
    # Keywords for hosting/datacenter
    hosting_keywords = [
        "hosting", "cloud", "server", "data center", "datacenter",
        "vps", "dedicated", "colocation", "colo", "rackspace",
        "aws", "amazon", "azure", "microsoft", "gcp", "google cloud", 
        "digitalocean", "linode", "vultr", "ovh", "hetzner", 
        "online.net", "scaleway", "leaseweb", "softlayer", "ibm corp", 
        "oracle cloud", "alibaba", "aeza", "timeweb", "beget", 
        "selectel", "mchost", "reg.ru", "fastvps", "ihc"
    ]
    
    # Check for keywords
    for keyword in hosting_keywords:
        if keyword in text_to_check:
            return "hosting"
    
    # If geoip API defined as hosting/proxy
    if geoip_hosting or geoip_proxy:
        return "hosting"
    
    # Mobile providers
    if geoip_mobile:
        return "mobile"
    
    # Default is residential
    return "residential"


def is_datacenter_network(asn: str, asn_name: str, isp: str, org: str, geoip_hosting: bool = False) -> bool:
    """
    Determines if the network is a datacenter
    
    Args:
        asn: ASN number
        asn_name: ASN name
        isp: ISP provider
        org: Organization
        geoip_hosting: Hosting flag from geoip API
        
    Returns:
        bool: True if it's a datacenter
    """
    # Use the same logic as for type classification
    text_to_check = f"{asn} {asn_name} {isp} {org}".lower()
    
    hosting_keywords = [
        "hosting", "cloud", "server", "data center", "datacenter",
        "vps", "dedicated", "colocation", "colo", "rackspace",
        "aws", "amazon", "azure", "microsoft", "gcp", "google cloud", 
        "digitalocean", "linode", "vultr", "ovh", "hetzner", 
        "online.net", "scaleway", "leaseweb", "softlayer", "ibm corp", 
        "oracle cloud", "alibaba", "aeza", "timeweb", "beget", 
        "selectel", "mchost", "reg.ru", "fastvps", "ihc"
    ]
    
    for keyword in hosting_keywords:
        if keyword in text_to_check:
            return True
    
    return geoip_hosting


async def get_geoip_info(ip: str) -> Dict:
    """
    Obtains geolocation and network info with a fallback system
    
    1. Tries ip-api.com
    2. If limit reached or error -> Tries ipapi.co
    """
    # 1. First attempt: ip-api.com
    url_primary = settings.IP_API_URL.format(ip=ip)
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(url_primary)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return _parse_ip_api_v1(data, ip)
                elif data.get("message") == "too many requests":
                    # Limit reached, proceed to fallback
                    pass
    except Exception:
        pass

    # 2. Second attempt: ipapi.co (Fallback)
    url_fallback = settings.IPAPI_CO_URL.format(ip=ip)
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            response = await client.get(url_fallback)
            if response.status_code == 200:
                data = response.json()
                if not data.get("error"):
                    return _parse_ipapi_co(data, ip)
    except Exception:
        pass

    # 3. Third attempt: ipwho.is
    url_ipwhois = settings.IPWHOIS_URL.format(ip=ip)
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(url_ipwhois)
            if response.status_code == 200:
                data = response.json()
                if data.get("success"):
                    return _parse_ip_whois(data, ip)
    except Exception:
        pass

    # 4. Fourth attempt: freeipapi.com
    url_freeipapi = settings.FREEIPAPI_URL.format(ip=ip)
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(url_freeipapi)
            if response.status_code == 200:
                data = response.json()
                return _parse_free_ipapi(data, ip)
    except Exception:
        pass
    
    # 5. Basic response if everything fails
    return {
        "country": "Unknown", "country_name": "Unknown", "region": "", "city": "Unknown",
        "lat": 0, "lon": 0, "asn": "Unknown", "asn_name": "", "isp": "Unknown",
        "org": "", "type": "residential", "query": ip, "status": "fail"
    }


def _parse_ip_api_v1(data: Dict, ip: str) -> Dict:
    """Parsing response from ip-api.com"""
    asn = data.get("as", "") or ""
    asn_name = data.get("asname", "") or ""
    isp = data.get("isp") or "Unknown"
    org = data.get("org") or ""
    
    ip_type = classify_network_type(
        asn, asn_name, isp, org,
        data.get("hosting"), data.get("proxy"), data.get("mobile")
    )
    
    return {
        "country": data.get("countryCode") or "Unknown",
        "country_name": data.get("country") or "Unknown",
        "region": data.get("regionName") or "",
        "city": data.get("city") or "Unknown",
        "lat": data.get("lat") or 0,
        "lon": data.get("lon") or 0,
        "asn": asn or "Unknown",
        "asn_name": asn_name or "",
        "isp": isp or "Unknown",
        "org": org or "",
        "type": ip_type,
        "query": ip,
        "status": "success"
    }


def _parse_ipapi_co(data: Dict, ip: str) -> Dict:
    """Parsing response from ipapi.co"""
    asn = data.get("asn", "") or "Unknown"
    isp = data.get("org") or "Unknown" # In ipapi.co, 'org' often contains ISP
    
    # ipapi.co doesn't provide a hosting flag directly, classify manually
    ip_type = classify_network_type(asn, "", isp, "", False, False, False)
    
    return {
        "country": data.get("country_code") or "Unknown",
        "country_name": data.get("country_name") or "Unknown",
        "region": data.get("region") or "",
        "city": data.get("city") or "Unknown",
        "lat": data.get("latitude") or 0,
        "lon": data.get("longitude") or 0,
        "asn": asn,
        "asn_name": "",
        "isp": isp,
        "org": data.get("org") or "",
        "type": ip_type,
        "query": ip,
        "status": "success"
    }


def _parse_ip_whois(data: Dict, ip: str) -> Dict:
    """Parsing response from ipwho.is"""
    asn = data.get("connection", {}).get("asn", "") or "Unknown"
    asn_name = data.get("connection", {}).get("org", "") or ""
    isp = data.get("connection", {}).get("isp") or "Unknown"
    
    ip_type = classify_network_type(
        str(asn), asn_name, isp, "",
        False, False, False
    )
    
    return {
        "country": data.get("country_code") or "Unknown",
        "country_name": data.get("country") or "Unknown",
        "region": data.get("region") or "",
        "city": data.get("city") or "Unknown",
        "lat": data.get("latitude") or 0,
        "lon": data.get("longitude") or 0,
        "asn": f"AS{asn}" if asn and "AS" not in str(asn) else str(asn),
        "asn_name": asn_name,
        "isp": isp,
        "org": data.get("connection", {}).get("org") or "",
        "type": ip_type,
        "query": ip,
        "status": "success"
    }


def _parse_free_ipapi(data: Dict, ip: str) -> Dict:
    """Parsing response from freeipapi.com"""
    # freeipapi returns asn as a number
    asn_val = data.get("as", "")
    asn = f"AS{asn_val}" if asn_val else "Unknown"
    
    return {
        "country": data.get("countryCode") or "Unknown",
        "country_name": data.get("countryName") or "Unknown",
        "region": data.get("regionName") or "",
        "city": data.get("cityName") or "Unknown",
        "lat": data.get("latitude") or 0,
        "lon": data.get("longitude") or 0,
        "asn": asn,
        "asn_name": "",
        "isp": "Unknown", # freeipapi doesn't always provide ISP separately
        "org": "",
        "type": "residential",
        "query": ip,
        "status": "success"
    }


async def get_ripe_rdap_info(ip: str) -> Dict:
    """
    Obtains additional info via RIPE RDAP (optional)
    
    Args:
        ip: IP address
        
    Returns:
        Dict: Additional info from RIPE
    """
    url = settings.RIPE_RDAP_URL.format(ip=ip)
    
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "rdap_available": True,
                    "entities": data.get("entities", []),
                    "networks": data.get("networks", [])
                }
    except Exception:
        pass
    
    return {"rdap_available": False}

