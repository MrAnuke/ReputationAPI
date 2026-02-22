"""
Service for result explanation (explainability)
"""
from typing import Dict, List


def generate_explanation(risk_data: Dict, security_data: Dict, network_data: Dict) -> Dict:
    """
    Generates a clear explanation of the check result
    
    Args:
        risk_data: Risk data
        security_data: Security data
        network_data: Network data
        
    Returns:
        Dict: Explanation for different audiences
    """
    risk_score = risk_data.get("risk_score", 0)
    risk_level = risk_data.get("risk_level", "safe")
    risk_factors = risk_data.get("risk_factors", [])
    
    # SOC (Security Operations Center) explanation
    soc_explanation = _generate_soc_explanation(risk_score, risk_level, risk_factors, security_data)
    
    # Antifraud explanation
    antifraud_explanation = _generate_antifraud_explanation(risk_score, risk_level, risk_factors, network_data)
    
    # User explanation
    user_explanation = _generate_user_explanation(risk_score, risk_level, risk_factors)
    
    return {
        "soc": soc_explanation,
        "antifraud": antifraud_explanation,
        "user": user_explanation
    }


def _generate_soc_explanation(
    risk_score: float,
    risk_level: str,
    risk_factors: List[Dict],
    security_data: Dict
) -> Dict:
    """Explanation for SOC"""
    explanation = {
        "summary": f"Risk Level: {risk_level.upper()} (Score: {risk_score}/100)",
        "threat_indicators": [],
        "recommendations": []
    }
    
    # Risk factor analysis
    high_severity_factors = [f for f in risk_factors if f.get("severity") == "high"]
    medium_severity_factors = [f for f in risk_factors if f.get("severity") == "medium"]
    
    if high_severity_factors:
        explanation["threat_indicators"].append({
            "level": "HIGH",
            "count": len(high_severity_factors),
            "factors": [f.get("code") for f in high_severity_factors]
        })
    
    if medium_severity_factors:
        explanation["threat_indicators"].append({
            "level": "MEDIUM",
            "count": len(medium_severity_factors),
            "factors": [f.get("code") for f in medium_severity_factors]
        })
    
    # Recommendations
    if risk_level == "high":
        explanation["recommendations"].append("Block IP immediately")
        explanation["recommendations"].append("Investigate this IP's activity in logs")
    elif risk_level == "suspicious":
        explanation["recommendations"].append("Monitor IP activity")
        explanation["recommendations"].append("Consider temporary blocking")
    elif risk_level == "low":
        explanation["recommendations"].append("Continue monitoring")
    
    # Blacklist info
    blacklists = security_data.get("blacklists", [])
    if blacklists:
        explanation["blacklist_details"] = {
            "count": len(blacklists),
            "lists": blacklists,
            "impact": "HIGH" if len(blacklists) >= 3 else "MEDIUM"
        }
    
    return explanation


def _generate_antifraud_explanation(
    risk_score: float,
    risk_level: str,
    risk_factors: List[Dict],
    network_data: Dict
) -> Dict:
    """Explanation for antifraud systems"""
    explanation = {
        "fraud_probability": _calculate_fraud_probability(risk_score, risk_factors),
        "risk_signals": [],
        "mitigation_factors": []
    }
    
    # Fraud signals
    for factor in risk_factors:
        if factor.get("code") in ["TOR_EXIT_NODE", "PROXY_DETECTED", "VPN_DETECTED"]:
            explanation["risk_signals"].append({
                "signal": factor.get("code"),
                "description": factor.get("description"),
                "weight": factor.get("weight")
            })
    
    # Risk mitigation factors
    for factor in risk_factors:
        if factor.get("mitigation"):
            explanation["mitigation_factors"].append({
                "factor": factor.get("code"),
                "description": factor.get("description"),
                "reduction": abs(factor.get("weight", 0))
            })
    
    # Transaction recommendation
    if risk_score > 50:
        explanation["transaction_recommendation"] = "BLOCK"
    elif risk_score > 30:
        explanation["transaction_recommendation"] = "REVIEW"
    else:
        explanation["transaction_recommendation"] = "ALLOW"
    
    return explanation


def _generate_user_explanation(
    risk_score: float,
    risk_level: str,
    risk_factors: List[Dict]
) -> Dict:
    """Simple explanation for regular users"""
    explanations_map = {
        "safe": "This IP address looks safe and does not raise suspicion.",
        "low": "This IP address has a low risk level. Minor suspicious signs were detected, but they could be false positives.",
        "suspicious": "This IP address is suspicious. Caution is recommended when interacting.",
        "high": "This IP address has a high risk level. It is recommended to avoid interaction with this address."
    }
    
    explanation = {
        "level": risk_level,
        "message": explanations_map.get(risk_level, "Unknown risk level"),
        "score": risk_score,
        "main_concerns": []
    }
    
    # Main concerns (user-friendly)
    user_friendly_codes = {
        "TOR_EXIT_NODE": "Tor network is used",
        "PROXY_DETECTED": "Proxy server detected",
        "VPN_DETECTED": "VPN detected",
        "BLACKLIST_REPUTATION": "IP is in undesirable address lists",
        "BLACKLIST_MALWARE": "Botnet or malware detected",
        "BLACKLIST_ATTACK": "IP is linked to network attacks and scanning",
        "ADMIN_BLACKLIST": "High danger level"
    }
    
    for factor in risk_factors[:3]:  # Top 3 only
        code = factor.get("code", "")
        if code in user_friendly_codes:
            explanation["main_concerns"].append(user_friendly_codes[code])
    
    return explanation


def _calculate_fraud_probability(risk_score: float, risk_factors: List[Dict]) -> float:
    """Calculates fraud probability"""
    base_probability = risk_score / 100.0
    
    # Adjust based on factors
    fraud_indicators = ["TOR_EXIT_NODE", "PROXY_DETECTED", "BLACKLIST_MALWARE", "BLACKLIST_ATTACK"]
    fraud_factor_count = sum(1 for f in risk_factors if f.get("code") in fraud_indicators)
    
    if fraud_factor_count > 0:
        base_probability = min(1.0, base_probability + (fraud_factor_count * 0.1))
    
    return round(base_probability * 100, 1)


