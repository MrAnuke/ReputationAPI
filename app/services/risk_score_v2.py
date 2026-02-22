"""
Production-grade risk score calculation system with a transparent formula
"""
from typing import Dict, List
from app.services.blacklist_classifier import categorize_blacklists, get_blacklist_weight
from app.services.trusted_asn import is_trusted_asn, get_trust_level


# ===== WEIGHTS FOR RISK SCORE CALCULATION =====

# Datacenter / Residential
WEIGHT_DATACENTER = 10  # Base risk for datacenter
WEIGHT_RESIDENTIAL = 0  # Residential does not add risk

# VPN / Proxy / TOR
WEIGHT_TOR = 60  # Highest priority
WEIGHT_PROXY = 20  # Medium risk
WEIGHT_VPN = 15  # Medium-low risk
WEIGHT_PROXY_VPN_COMBO = 30  # Combination of proxy + VPN

# Blacklist types (hard vs soft)
# Hard blacklists (malware, reputation) - high weight
# Soft blacklists (spam) - low weight
# Weights are defined in blacklist_classifier.py

# Reports / Abuse history
WEIGHT_REPORTS_CRITICAL = 30  # 50+ reports
WEIGHT_REPORTS_HIGH = 20  # 21-50 reports
WEIGHT_REPORTS_MEDIUM = 15  # 11-20 reports
WEIGHT_REPORTS_LOW = 8  # 1-10 reports

# Trusted ASNs (risk reduction)
TRUST_REDUCTION_HIGH = -40  # High trust (Google, Cloudflare)
TRUST_REDUCTION_MEDIUM = -20  # Medium trust
TRUST_REDUCTION_ANYCAST = -10  # Additional reduction for anycast

# Combination factors
WEIGHT_MULTIPLE_FACTORS_3PLUS = 10  # 3+ risk factors
WEIGHT_MULTIPLE_FACTORS_2 = 5  # 2 risk factors


def calculate_risk_score_v2(security_data: Dict, network_data: Dict) -> Dict:
    """
    Production-grade risk score calculation with a transparent formula
    
    Formula:
    score = base_score 
         + datacenter_weight (if datacenter)
         + tor_weight (if TOR)
         + proxy_vpn_weight (if proxy/VPN)
         + blacklist_weights (sum of all blacklist weights)
         + reports_weight (based on number of reports)
         + multiple_factors_bonus (if multiple factors present)
         - trust_reduction (if trusted ASN)
    
    Args:
        security_data: IP security data
        network_data: Network data (geoip)
        
    Returns:
        Dict: Risk score, risk level, and detailed factors
    """
    score = 0.0
    risk_factors = []
    confidence_score = 90.0  # Initial confidence (realistic, not 100%)
    
    # Get data
    is_tor = security_data.get("is_tor", False)
    is_proxy = security_data.get("is_proxy", False)
    is_vpn = security_data.get("is_vpn", False)
    is_datacenter = security_data.get("is_datacenter", False)
    blacklists = security_data.get("blacklists", []) or []
    reports = int(security_data.get("reports", 0) or 0)
    network_type = network_data.get("type", "") or ""
    asn = network_data.get("asn", "") or ""
    asn_name = network_data.get("asn_name", "") or ""
    
    # 1. TOR (highest priority)
    if is_tor:
        score += WEIGHT_TOR
        risk_factors.append({
            "code": "TOR_EXIT_NODE",
            "description": "IP is a Tor exit node",
            "weight": WEIGHT_TOR,
            "severity": "high"
        })
    
    # 2. Blacklists (categorized)
    if blacklists:
        categorized = categorize_blacklists(blacklists)
        total_blacklist_weight = 0
        
        for bl in blacklists:
            weight = get_blacklist_weight(bl)
            total_blacklist_weight += weight
            
            bl_info = categorize_blacklists([bl])
            for category, items in bl_info.items():
                if items:
                    item = items[0]
                    risk_factors.append({
                        "code": f"BLACKLIST_{category.upper()}",
                        "description": f"IP in blacklist: {bl} ({item['description']})",
                        "weight": weight,
                        "severity": item['severity'],
                        "blacklist_name": bl,
                        "blacklist_type": category
                    })
        
        # Apply weight considering count (but not linearly)
        if len(blacklists) >= 4:
            total_blacklist_weight = min(total_blacklist_weight * 1.2, 50)  # Max 50
        elif len(blacklists) >= 2:
            total_blacklist_weight = min(total_blacklist_weight * 1.1, 40)
        
        score += total_blacklist_weight
        
        # Lower confidence for multiple blacklists
        if len(blacklists) > 1:
            confidence_score -= 5 * len(blacklists)
    
    # 3. Proxy/VPN
    if is_proxy and is_vpn:
        score += WEIGHT_PROXY_VPN_COMBO
        risk_factors.append({
            "code": "PROXY_VPN_COMBO",
            "description": "Both Proxy and VPN detected",
            "weight": WEIGHT_PROXY_VPN_COMBO,
            "severity": "high"
        })
    elif is_proxy:
        score += WEIGHT_PROXY
        risk_factors.append({
            "code": "PROXY_DETECTED",
            "description": "Proxy detected",
            "weight": WEIGHT_PROXY,
            "severity": "medium"
        })
    elif is_vpn:
        score += WEIGHT_VPN
        risk_factors.append({
            "code": "VPN_DETECTED",
            "description": "VPN detected",
            "weight": WEIGHT_VPN,
            "severity": "medium"
        })
    
    # 4. Datacenter / Residential
    # First check if ASN is trusted (for mitigation)
    trusted_info_precheck = is_trusted_asn(asn)
    is_trusted = trusted_info_precheck is not None
    
    if network_type == "hosting" or is_datacenter:
        # Datacenter adds risk if ASN is NOT trusted.
        # Now we add base risk even if there are no other factors,
        # as this is a server IP, not a regular user.
        if not is_trusted:
            # Special bonus for "anonymous" or frequently used for attacks hostings
            is_suspicious_hosting = any(kw in f"{asn_name} {network_data.get('isp', '')}".lower() for kw in ["aeza", "mchost", "fastvps", "ihc"])
            
            current_weight = WEIGHT_DATACENTER
            if is_suspicious_hosting:
                current_weight += 5 # Small penalty for anonymous hostings
                
            score += current_weight
            risk_factors.append({
                "code": "DATACENTER_IP",
                "description": "IP belongs to a datacenter (Server/Hosting IP)",
                "weight": current_weight,
                "severity": "low"
            })
        # If ASN is trusted, datacenter adds no points (Google, Cloudflare, etc.)
    
    # 5. Reports / Abuse history
    if reports > 50:
        score += WEIGHT_REPORTS_CRITICAL
        risk_factors.append({
            "code": "ABUSE_REPORTS_CRITICAL",
            "description": f"Critical number of abuse reports: {reports}",
            "weight": WEIGHT_REPORTS_CRITICAL,
            "severity": "high"
        })
    elif reports > 20:
        score += WEIGHT_REPORTS_HIGH
        risk_factors.append({
            "code": "ABUSE_REPORTS_HIGH",
            "description": f"High number of abuse reports: {reports}",
            "weight": WEIGHT_REPORTS_HIGH,
            "severity": "high"
        })
    elif reports > 10:
        score += WEIGHT_REPORTS_MEDIUM
        risk_factors.append({
            "code": "ABUSE_REPORTS_MEDIUM",
            "description": f"Medium number of abuse reports: {reports}",
            "weight": WEIGHT_REPORTS_MEDIUM,
            "severity": "medium"
        })
    elif reports > 0:
        score += WEIGHT_REPORTS_LOW
        risk_factors.append({
            "code": "ABUSE_REPORTS_LOW",
            "description": f"Several abuse reports: {reports}",
            "weight": WEIGHT_REPORTS_LOW,
            "severity": "low"
        })
    
    # 6. Combination factors
    risk_factors_count = sum([
        1 if is_tor else 0,
        1 if len(blacklists) > 0 else 0,
        1 if is_proxy or is_vpn else 0,
        1 if reports > 0 else 0
    ])
    
    if risk_factors_count >= 3:
        score += WEIGHT_MULTIPLE_FACTORS_3PLUS
        risk_factors.append({
            "code": "MULTIPLE_RISK_FACTORS",
            "description": f"Detected {risk_factors_count} risk factors",
            "weight": WEIGHT_MULTIPLE_FACTORS_3PLUS,
            "severity": "high"
        })
    elif risk_factors_count >= 2:
        score += WEIGHT_MULTIPLE_FACTORS_2
        risk_factors.append({
            "code": "SEVERAL_RISK_FACTORS",
            "description": f"Detected {risk_factors_count} risk factors",
            "weight": WEIGHT_MULTIPLE_FACTORS_2,
            "severity": "medium"
        })
    
    # 7. False Positive Mitigation - trusted ASNs
    # Use already obtained info from precheck or get again
    trusted_info = trusted_info_precheck if trusted_info_precheck else is_trusted_asn(asn)
    trust_reduction = 0
    is_anycast = None  # Using None instead of False by default
    
    if trusted_info:
        trust_level = trusted_info.get("trust_level", "low")
        anycast_info = trusted_info.get("anycast")
        
        # Set is_anycast only if precisely known
        if anycast_info is not None:
            is_anycast = bool(anycast_info)
        
        # Apply mitigation (risk reduction), but DO NOT add to risk_factors
        # organization_trust_level will be set separately, this is not a risk factor
        if trust_level == "high":
            trust_reduction = TRUST_REDUCTION_HIGH
        elif trust_level == "medium":
            trust_reduction = TRUST_REDUCTION_MEDIUM
        
        # Additional reduction for anycast (only if precisely known)
        if is_anycast is True:
            trust_reduction += TRUST_REDUCTION_ANYCAST
        
        # Apply risk reduction (don't add to risk_factors - it's mitigation, not risk)
        score += trust_reduction  # trust_reduction is negative
        
        # Increase confidence for trusted ASN (but not to 100%)
        if trust_level == "high":
            confidence_score = min(95.0, confidence_score + 5.0)  # Max 95% for trusted
        elif trust_level == "medium":
            confidence_score = min(92.0, confidence_score + 2.0)  # Max 92% for medium trust
    
    # 8. Range limit 0-100
    score = max(0.0, min(100.0, float(score)))
    
    # 9. Confidence score calculation
    # Lower confidence if data is missing
    if not network_data or network_data.get("status") == "fail":
        confidence_score -= 20
    if not blacklists and not is_tor and not is_proxy and not is_vpn:
        confidence_score -= 10  # No safety data
    
    confidence_score = max(0.0, min(100.0, confidence_score))
    
    # 10. Risk level determination
    if score >= 70:
        risk_level = "high"
    elif score >= 40:
        risk_level = "suspicious"
    elif score >= 15:
        risk_level = "low"
    else:
        risk_level = "safe"
    
    # 11. organization_trust_level determination (only for trusted ASN, otherwise null)
    # This is NOT a risk factor, but info about trust in the organization
    if trusted_info:
        organization_trust_level = trusted_info.get("trust_level", "low")
    else:
        organization_trust_level = None  # Not "low", but null - no trust info
    
    return {
        "risk_score": round(score, 1),
        "risk_level": risk_level,
        "confidence_score": round(confidence_score, 1),
        "risk_factors": risk_factors,
        "is_anycast": is_anycast,
        "organization_trust_level": organization_trust_level,
        "calculation_details": {
            "base_score": 0,
            "datacenter_weight": (15 if (((network_type == "hosting" or is_datacenter) and not (trusted_info is not None)) and any(kw in f"{asn_name} {network_data.get('isp', '')}".lower() for kw in ["aeza", "mchost", "fastvps", "ihc"])) else (WEIGHT_DATACENTER if ((network_type == "hosting" or is_datacenter) and not (trusted_info is not None)) else 0)),
            "tor_weight": WEIGHT_TOR if is_tor else 0,
            "proxy_vpn_weight": (WEIGHT_PROXY_VPN_COMBO if (is_proxy and is_vpn) else (WEIGHT_PROXY if is_proxy else (WEIGHT_VPN if is_vpn else 0))),
            "blacklist_total_weight": sum([get_blacklist_weight(bl) for bl in blacklists]),
            "reports_weight": (WEIGHT_REPORTS_CRITICAL if reports > 50 else (WEIGHT_REPORTS_HIGH if reports > 20 else (WEIGHT_REPORTS_MEDIUM if reports > 10 else (WEIGHT_REPORTS_LOW if reports > 0 else 0)))),
            "multiple_factors_bonus": (WEIGHT_MULTIPLE_FACTORS_3PLUS if risk_factors_count >= 3 else (WEIGHT_MULTIPLE_FACTORS_2 if risk_factors_count >= 2 else 0)),
            "trust_reduction": trust_reduction,
            "final_score": round(score, 1)
        }
    }

