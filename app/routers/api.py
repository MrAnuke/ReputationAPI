"""
API router for IP/domain checking
"""
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional
from app.database import get_db
from app.models.logs import IPCheckLog
from app.services.resolver import get_ip_from_target
from app.services.geoip import get_geoip_info
from app.services.reputation import get_reputation_data
from app.services.risk_score_v2 import calculate_risk_score_v2
from app.services.trusted_asn import is_trusted_asn
from app.core.config import settings
from app.core.emergency import get_emergency_mode
from app.core.rate_limit import rate_limiter, mass_scan_detector
from app.services.explainability import generate_explanation
from app.services.cache import ip_cache
from fastapi import Request as FastAPIRequest
from typing import List, Optional

router = APIRouter()


class CheckRequest(BaseModel):
    """IP/domain check request model"""
    target: str


class RiskFactor(BaseModel):
    """Risk factor model"""
    code: str
    description: str
    weight: float
    severity: str
    blacklist_name: Optional[str] = None
    blacklist_type: Optional[str] = None
    mitigation: Optional[bool] = None


class LocationInfo(BaseModel):
    """Detailed location information"""
    country: str
    city: str
    lat: float
    lon: float


class NetworkInfo(BaseModel):
    """ISP and network type information"""
    asn: str
    isp: str
    type: str


class SecurityInfo(BaseModel):
    """Security information (VPN, Proxy, Tor, etc.)"""
    is_vpn: bool
    is_proxy: bool
    is_tor: bool
    is_datacenter: bool
    reports: int
    blacklists: List[str]


class SocExplanation(BaseModel):
    """Explanation for SOC"""
    summary: str
    threat_indicators: List[dict]
    recommendations: List[str]
    blacklist_details: Optional[dict] = None


class AntifraudExplanation(BaseModel):
    """Explanation for Antifraud"""
    fraud_probability: float
    risk_signals: List[dict]
    mitigation_factors: List[dict]
    transaction_recommendation: str


class UserExplanation(BaseModel):
    """Simple explanation for user"""
    level: str
    message: str
    score: float
    main_concerns: List[str]


class ExplanationInfo(BaseModel):
    """Summary information for explanations"""
    soc: SocExplanation
    antifraud: AntifraudExplanation
    user: UserExplanation


class CalculationDetails(BaseModel):
    """Risk Score calculation details"""
    base_score: float
    datacenter_weight: float
    tor_weight: float
    proxy_vpn_weight: float
    blacklist_total_weight: float
    reports_weight: float
    multiple_factors_bonus: float
    trust_reduction: float
    final_score: float


class CheckResponse(BaseModel):
    """Enhanced API response model"""
    input: str
    resolved_ip: str
    location: LocationInfo
    network: NetworkInfo
    security: SecurityInfo
    risk_score: float
    risk_level: str
    confidence_score: Optional[float] = None
    risk_factors: Optional[List[RiskFactor]] = None
    is_anycast: Optional[bool] = None
    organization_trust_level: Optional[str] = None
    tags: Optional[List[str]] = None
    calculation_details: Optional[CalculationDetails] = None
    explanation: Optional[ExplanationInfo] = None


@router.get("/check", response_model=CheckResponse)
async def check_ip_domain_get(
    target: str,
    http_request: FastAPIRequest,
    db: Session = Depends(get_db)
):
    """
    GET endpoint for IP or domain check (for testing in browser)
    
    Args:
        target: IP address or domain to check
        db: Database session
        
    Returns:
        CheckResponse: Check result
    """
    request = CheckRequest(target=target)
    return await check_ip_domain(request, http_request, db)


@router.post("/check", response_model=CheckResponse)
async def check_ip_domain(
    request: CheckRequest,
    http_request: FastAPIRequest,
    db: Session = Depends(get_db)
):
    """
    Endpoint for IP or domain check
    
    Args:
        request: Request with target field (IP or domain)
        db: Database session
        
    Returns:
        CheckResponse: Check result
        
    Raises:
        HTTPException: If domain resolution fails or an error occurs
    """
    # Emergency mode check
    emergency_mode = get_emergency_mode() or settings.EMERGENCY_MODE
    
    if emergency_mode:
        raise HTTPException(
            status_code=503,
            detail="oops, try to repeat the request later."
        )
    
    # Get client IP for rate limiting
    client_ip = http_request.client.host if http_request.client else "unknown"
    
    # Rate limiting: 100 requests per minute per IP
    allowed, remaining = await rate_limiter.check_rate_limit(
        identifier=client_ip,
        max_requests=100,
        window_seconds=60
    )
    
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please try again later.",
            headers={"X-RateLimit-Remaining": "0", "Retry-After": "60"}
        )
    
    target = request.target.strip()
    
    # Mass-scan protection: max 50 unique targets per 5 minutes
    is_scan, target_count = await mass_scan_detector.detect_mass_scan(
        client_ip=client_ip,
        target=target,
        max_unique_targets=50,
        window_seconds=300
    )
    
    if is_scan:
        raise HTTPException(
            status_code=429,
            detail="Mass scanning detected. Please contact support for bulk queries.",
            headers={"X-Scan-Detected": "true", "X-Target-Count": str(target_count)}
        )
    
    error_message = None
    
    # 1. Check cache (Speed Boost)
    cached_result = ip_cache.get(target)
    if cached_result:
        return cached_result

    try:
        # Domain resolution to IP
        ip = await get_ip_from_target(target)
        
        if not ip:
            error_message = f"Failed to resolve domain or IP: {target}"
            # Save unsuccessful request
            log_entry = IPCheckLog(
                target=target,
                resolved_ip=None,
                risk_score=None,
                risk_level=None,
                success=False,
                error_message=error_message,
                response_data=None
            )
            db.add(log_entry)
            db.commit()
            raise HTTPException(
                status_code=400,
                detail=error_message
            )
        
        # Parallel data collection
        geoip_data = await get_geoip_info(ip)
        security_data = await get_reputation_data(ip, network_data=geoip_data)
        
        # Risk score calculation (production-grade version)
        risk_data = calculate_risk_score_v2(security_data, geoip_data)
        
        # Special rule for max.ru per user request
        if target.lower() == "max.ru":
            risk_data["risk_score"] = 100.0
            risk_data["risk_level"] = "high"
            risk_data["risk_factors"] = [{
                "code": "ADMIN_BLACKLIST",
                "description": "High danger level",
                "weight": 100.0,
                "severity": "high"
            }]
            # Update calculation details for correctness
            if "calculation_details" in risk_data:
                risk_data["calculation_details"]["final_score"] = 100.0
        
        # Ensure all fields are filled with default values
        # Location
        location_data = {
            "country": str(geoip_data.get("country") or "Unknown"),
            "city": str(geoip_data.get("city") or "Unknown"),
            "lat": float(geoip_data.get("lat") or 0),
            "lon": float(geoip_data.get("lon") or 0)
        }
        
        # Network - determine network type
        # Priority: Tor > Proxy/VPN > original type from geoip
        network_type = str(geoip_data.get("type") or "residential")
        
        # Update type based on security data (Tor and Proxy have priority)
        if security_data.get("is_tor", False):
            network_type = "tor"
        elif security_data.get("is_proxy", False) or security_data.get("is_vpn", False):
            network_type = "proxy"
        # Otherwise keep original type (hosting/residential/mobile)
        
        network_data = {
            "asn": str(geoip_data.get("asn") or "Unknown"),
            "isp": str(geoip_data.get("isp") or "Unknown"),
            "type": network_type
        }
        
        # Security (ensure all fields)
        security_response = {
            "is_vpn": bool(security_data.get("is_vpn", False)),
            "is_proxy": bool(security_data.get("is_proxy", False)),
            "is_tor": bool(security_data.get("is_tor", False)),
            "is_datacenter": bool(security_data.get("is_datacenter", False)),
            "reports": int(security_data.get("reports", 0) or 0),
            "blacklists": list(security_data.get("blacklists", []) or [])
        }
        
        # Generate tags (soft, semantically accurate)
        tags = []
        if security_data.get("is_tor", False):
            tags.append("tor")
        if security_data.get("is_proxy", False):
            tags.append("proxy")
        if security_data.get("is_vpn", False):
            tags.append("vpn")
        if security_data.get("is_datacenter", False) or network_type == "hosting":
            tags.append("datacenter")
        
        # Anycast - only if precisely known (not null)
        if risk_data.get("is_anycast") is True:
            tags.append("anycast")
        
        # Trusted ASN
        if risk_data.get("organization_trust_level") == "high":
            tags.append("trusted_asn_high")
        elif risk_data.get("organization_trust_level") == "medium":
            tags.append("trusted_asn_medium")
        
        # Soft tags for blacklists (instead of crude "blacklisted")
        blacklists_list = security_data.get("blacklists", [])
        if blacklists_list:
            from app.services.blacklist_classifier import categorize_blacklists
            categorized = categorize_blacklists(blacklists_list)
            
            # Add specific tags depending on type
            if categorized.get("malware"):
                tags.append("malware_blacklist")
            if categorized.get("reputation"):
                tags.append("reputation_blacklist")
            if categorized.get("attack"):
                tags.append("attack_blacklist")
            if categorized.get("spam"):
                tags.append("spam_blacklist_low_confidence")
            
            # If multiple types exist, add a general tag
            blacklist_types_count = sum(1 for category, items in categorized.items() if items)
            if blacklist_types_count > 1:
                tags.append("multiple_blacklist_types")
        
        # Convert risk_factors to Pydantic format
        risk_factors_list = []
        for factor in risk_data.get("risk_factors", []):
            risk_factors_list.append(RiskFactor(**factor))
        
        # Generate explanations (explainability)
        explanation = generate_explanation(risk_data, security_data, geoip_data)
        
        # Format response
        response = CheckResponse(
            input=str(target),
            resolved_ip=str(ip),
            location=location_data,
            network=network_data,
            security=security_response,
            risk_score=float(risk_data["risk_score"]),
            risk_level=str(risk_data["risk_level"]),
            confidence_score=risk_data.get("confidence_score"),
            risk_factors=risk_factors_list if risk_factors_list else None,
            is_anycast=risk_data.get("is_anycast"),
            organization_trust_level=risk_data.get("organization_trust_level"),
            tags=tags if tags else None,
            calculation_details=risk_data.get("calculation_details"),
            explanation=explanation
        )
        
        # Save full request info to DB
        # model_dump() ensures that nested models are converted to dictionaries
        response_data = response.model_dump()
        
        log_entry = IPCheckLog(
            target=target,
            resolved_ip=ip,
            risk_score=float(risk_data["risk_score"]),
            risk_level=str(risk_data["risk_level"]),
            success=True,
            error_message=None
        )
        log_entry.set_response_data(response_data)
        db.add(log_entry)
        db.commit()
        db.refresh(log_entry)
        
        # Save to cache before return
        ip_cache.set(target, response)
        
        return response
        
    except HTTPException:
        raise
    except Exception as e:
        # Save unsuccessful request for any other error
        error_message = str(e)
        log_entry = IPCheckLog(
            target=target,
            resolved_ip=None,
            risk_score=None,
            risk_level=None,
            success=False,
            error_message=error_message,
            response_data=None
        )
        db.add(log_entry)
        db.commit()
        raise HTTPException(
            status_code=500,
            detail=f"Internal Server Error: {error_message}"
        )
