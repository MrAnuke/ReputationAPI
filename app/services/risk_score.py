"""
Service for calculating IP risk score
"""
from typing import Dict


def calculate_risk_score(security_data: Dict, network_data: Dict) -> Dict:
    """
    Risk score calculation based on security and network data.
    Improved algorithm with more accurate gradation.
    
    Args:
        security_data: IP security data
        network_data: Network data (geoip)
        
    Returns:
        Dict: Risk score and risk level
    """
    score = 0.0
    factors = []
    
    # 1. Tor → +60 (highest priority, very high risk)
    if security_data.get("is_tor", False):
        score += 60
        factors.append("Tor exit node")
    
    # 2. Blacklists - gradation by count
    blacklists = security_data.get("blacklists", [])
    blacklist_count = len(blacklists) if blacklists else 0
    
    if blacklist_count > 0:
        # Each blacklist adds points, but with diminishing returns
        if blacklist_count >= 4:
            score += 50  # Many blacklists = very high risk
            factors.append(f"{blacklist_count} blacklists (critical)")
        elif blacklist_count >= 2:
            score += 35  # Several blacklists = high risk
            factors.append(f"{blacklist_count} blacklists (high)")
        else:
            score += 25  # One blacklist = medium risk
            factors.append(f"{blacklist_count} blacklist (medium)")
    
    # 3. Proxy/VPN - separate assessment
    is_proxy = security_data.get("is_proxy", False)
    is_vpn = security_data.get("is_vpn", False)
    
    if is_proxy and is_vpn:
        score += 30  # Both proxy and VPN = high risk
        factors.append("Proxy + VPN")
    elif is_proxy:
        score += 20  # Only proxy = medium risk
        factors.append("Proxy detected")
    elif is_vpn:
        score += 15  # Only VPN = medium-low risk
        factors.append("VPN detected")
    
    # 4. Hosting/Datacenter - consider network type (only if no other serious risks)
    is_datacenter = security_data.get("is_datacenter", False)
    network_type = network_data.get("type", "") or ""
    
    # Hosting adds points only if there are no major risks (Tor, blacklists)
    has_serious_risks = security_data.get("is_tor", False) or blacklist_count > 0
    
    if (network_type == "hosting" or is_datacenter) and not has_serious_risks:
        # If hosting + has other risk factors, increase it
        if score > 20:  # Already has other risk factors (VPN/Proxy)
            score += 12  # Hosting amplifies risk
            factors.append("Hosting/Datacenter (risk amplifier)")
        elif score > 0:
            score += 5  # Hosting with minor risks
            factors.append("Hosting/Datacenter (low risk)")
        # If score is 0, don't add points for hosting (it's normal for legitimate servers)
    
    # 5. Reports - gradation by count
    reports = security_data.get("reports", 0) or 0
    reports_int = int(reports)
    
    if reports_int > 50:
        score += 30  # Very many reports
        factors.append(f"{reports_int} reports (critical)")
    elif reports_int > 20:
        score += 20  # Many reports
        factors.append(f"{reports_int} reports (high)")
    elif reports_int > 10:
        score += 15  # Medium reports count
        factors.append(f"{reports_int} reports (medium)")
    elif reports_int > 0:
        score += 8  # Few reports
        factors.append(f"{reports_int} reports (low)")
    
    # 6. Combination of factors - bonus for multiple risks
    risk_factors_count = sum([
        1 if security_data.get("is_tor", False) else 0,
        1 if blacklist_count > 0 else 0,
        1 if is_proxy or is_vpn else 0,
        1 if reports_int > 0 else 0
    ])
    
    # Bonus only if real risk factors exist (not just hosting)
    if risk_factors_count >= 3:
        score += 10  # Multiple risk factors
        factors.append("Multiple risk factors")
    elif risk_factors_count >= 2:
        score += 5  # Several risk factors
        factors.append("Several risk factors")
    
    # 7. Basic estimate for regular IPs (no risks) - minimum score
    if score == 0:
        # Clean IP with no risks gets 0-2 points (almost safe)
        # Small variability based on country or other factors can be added
        country = network_data.get("country", "").upper() if network_data else ""
        # Some countries could have slightly higher base risk (optional)
        if country in ["CN", "RU", "KP"]:  # Example: configurable
            score += 1
            factors.append("Country-based low risk")
        else:
            score = 0  # Completely safe
    
    # 8. Range limit 0-100
    score = max(0.0, min(100.0, float(score)))
    
    # 9. Determine risk level with more accurate gradation
    if score >= 70:
        risk_level = "high"
    elif score >= 40:
        risk_level = "suspicious"
    elif score >= 15:
        risk_level = "low"
    else:
        risk_level = "safe"
    
    return {
        "risk_score": round(score, 1),
        "risk_level": risk_level,
        "factors": factors  # For debugging and info
    }

