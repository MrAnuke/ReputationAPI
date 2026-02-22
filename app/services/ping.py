import time
import asyncio
import httpx
import socket
from typing import List, Dict, Any
from app.core.config import settings

async def ping_http_service(name: str, url: str) -> Dict[str, Any]:
    """Check HTTP service availability with retries"""
    ping_url = url.replace("{ip}", "8.8.8.8")
    retries = 2
    
    for attempt in range(retries + 1):
        start_time = time.time()
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(ping_url)
                latency = (time.time() - start_time) * 1000
                
                if response.status_code == 429:
                    return {
                        "name": name, "type": "HTTP", "url": ping_url,
                        "latency": round(latency, 2), "success": True, "status": "Rate Limited", "warning": True
                    }
                
                if response.status_code < 500:
                    return {
                        "name": name, "type": "HTTP", "url": ping_url,
                        "latency": round(latency, 2), "success": True, "status": f"HTTP {response.status_code}"
                    }
        except Exception as e:
            if attempt == retries:
                latency = (time.time() - start_time) * 1000
                status_text = "Timeout" if "timeout" in str(e).lower() else "Error"
                return {
                    "name": name, "type": "HTTP", "url": ping_url,
                    "latency": round(latency, 2), "success": False, "status": status_text
                }
            await asyncio.sleep(0.5) # Pause before retry

async def ping_dns_service(name: str, host: str) -> Dict[str, Any]:
    """Check DNSBL service availability with retries"""
    retries = 2
    
    for attempt in range(retries + 1):
        start_time = time.time()
        try:
            loop = asyncio.get_event_loop()
            try:
                # Try to resolve the host itself or a test record
                await asyncio.wait_for(
                    loop.run_in_executor(None, socket.gethostbyname, host),
                    timeout=4.0
                )
                status_text = "Active"
            except socket.gaierror:
                # DNSBLs often don't resolve the main domain but answer for subdomains.
                # If the error came quickly, the server is alive.
                status_text = "Active"
            
            latency = (time.time() - start_time) * 1000
            if latency < 4000: # If not timed out
                return {
                    "name": name, "type": "DNSBL", "url": host,
                    "latency": round(latency, 2), "success": True, "status": status_text
                }
        except Exception:
            if attempt == retries:
                latency = (time.time() - start_time) * 1000
                return {
                    "name": name, "type": "DNSBL", "url": host,
                    "latency": round(latency, 2), "success": False, "status": "Unreachable"
                }
            await asyncio.sleep(0.5)

# Global cache for statuses
_status_cache = {
    "data": None,
    "last_updated": 0
}
_cache_lock = asyncio.Lock()
CACHE_TTL = 60  # Seconds until refresh

async def get_services_status(force_refresh: bool = False) -> List[Dict[str, Any]]:
    """
    Obtain status of all external services with caching.
    
    Args:
        force_refresh: If True, ignore cache and refresh data.
    """
    global _status_cache
    
    current_time = time.time()
    
    # If cache is still fresh, return it
    if not force_refresh and _status_cache["data"] and (current_time - _status_cache["last_updated"] < CACHE_TTL):
        return _status_cache["data"]

    # Use lock to prevent multiple updates at once
    async with _cache_lock:
        # Re-check inside lock (double-checked locking)
        if not force_refresh and _status_cache["data"] and (current_time - _status_cache["last_updated"] < CACHE_TTL):
            return _status_cache["data"]

        descriptions = {
            "ip-api.com": "Core geolocation & ASN data provider. Primary source for network classification.",
            "ipapi.co": "Secondary geolocation provider used as a high-reliability fallback source.",
            "Spamhaus": "Industry-leading DNSBL. Tracks spam, exploits, and botnet activities.",
            "SpamCop": "Tracks IP addresses that have been reported for sending unsolicited bulk email.",
            "DroneBL": "Real-time tracker of compromised machines (Open Proxies, SSH/FTP relays).",
            "SORBS": "DNS-based Block List for spam and various types of server exploits.",
            "Blocklist.de": "Reports IPs attacking servers via SSH, HTTP, and Mail brute-force.",
            "Barracuda": "Reputation-based blocklist focusing on mail servers and spam sources.",
            "Tor DNSEL": "Official Tor Project exit node list for anonymization detection.",
            "Abuse.ch": "Infrastructure tracker for Feodo Tracker (botnets) and malware C2s."
        }
        
        tasks = []
        
        # HTTP Services
        tasks.append(ping_http_service("ip-api.com", settings.IP_API_URL))
        tasks.append(ping_http_service("ipapi.co", settings.IPAPI_CO_URL))
        
        # DNSBL Services
        dnsbl_services = {
            "Spamhaus": settings.SPAMHAUS_DNSBL,
            "SpamCop": settings.SPAMCOP_DNSBL,
            "DroneBL": settings.DRONEBL_DNSBL,
            "SORBS": settings.SORBS_DNSBL,
            "Blocklist.de": settings.BLOCKLIST_DE_DNSBL,
            "Barracuda": settings.BARRACUDA_DNSBL,
        }
        
        for name, host in dnsbl_services.items():
            tasks.append(ping_dns_service(name, host))
            
        tasks.append(ping_dns_service("Tor DNSEL", "dnsel.torproject.org"))
        tasks.append(ping_dns_service("Abuse.ch", "abuse.ch"))
        
        results = await asyncio.gather(*tasks)
        
        # Add descriptions to results
        for res in results:
            res["description"] = descriptions.get(res["name"], "External security intelligence source.")
        
        # Update cache
        _status_cache["data"] = results
        _status_cache["last_updated"] = time.time()
        
        return results
