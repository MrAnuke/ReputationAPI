"""
List of trusted ASNs (Google, Cloudflare, Microsoft, AWS, etc.)
"""
TRUSTED_ASN = {
    # Google
    "AS15169": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS36040": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS36384": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS36385": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS36492": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS41264": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    "AS43515": {"name": "Google LLC", "trust_level": "high", "anycast": True},
    
    # Cloudflare
    "AS13335": {"name": "Cloudflare, Inc.", "trust_level": "high", "anycast": True},
    "AS209242": {"name": "Cloudflare, Inc.", "trust_level": "high", "anycast": True},
    
    # Microsoft / Azure
    "AS8075": {"name": "Microsoft Corporation", "trust_level": "high", "anycast": True},
    "AS8068": {"name": "Microsoft Corporation", "trust_level": "high", "anycast": True},
    "AS8069": {"name": "Microsoft Corporation", "trust_level": "high", "anycast": True},
    "AS12076": {"name": "Microsoft Corporation", "trust_level": "high", "anycast": True},
    
    # Amazon / AWS
    "AS16509": {"name": "Amazon.com, Inc.", "trust_level": "high", "anycast": True},
    "AS14618": {"name": "Amazon.com, Inc.", "trust_level": "high", "anycast": True},
    "AS38895": {"name": "Amazon.com, Inc.", "trust_level": "high", "anycast": True},
    "AS55960": {"name": "Amazon.com, Inc.", "trust_level": "high", "anycast": True},
    
    # Facebook / Meta
    "AS32934": {"name": "Facebook, Inc.", "trust_level": "high", "anycast": True},
    "AS63293": {"name": "Facebook, Inc.", "trust_level": "high", "anycast": True},
    
    # Akamai
    "AS16625": {"name": "Akamai Technologies", "trust_level": "high", "anycast": True},
    "AS21342": {"name": "Akamai Technologies", "trust_level": "high", "anycast": True},
    
    # Fastly
    "AS54113": {"name": "Fastly, Inc.", "trust_level": "high", "anycast": True},
    
    # Apple
    "AS714": {"name": "Apple Inc.", "trust_level": "high", "anycast": True},
    
    # Twitter / X
    "AS13414": {"name": "Twitter, Inc.", "trust_level": "high", "anycast": True},
    
    # Valve (Steam)
    "AS32590": {"name": "Valve Corporation", "trust_level": "high", "anycast": False},
    
    # Telegram
    "AS62041": {"name": "Telegram Messenger Inc", "trust_level": "high", "anycast": True},
    
    # Yandex
    "AS13238": {"name": "Yandex LLC", "trust_level": "high", "anycast": True},
    "AS208722": {"name": "Yandex.Cloud LLC", "trust_level": "medium", "anycast": False},
    
    # VK (Mail.ru)
    "AS47764": {"name": "VK Company", "trust_level": "high", "anycast": False},
    
    # Oracle Cloud
    "AS31898": {"name": "Oracle Corporation", "trust_level": "medium", "anycast": False},
    
    # DigitalOcean
    "AS14061": {"name": "DigitalOcean, LLC", "trust_level": "medium", "anycast": False},
    
    # Selectel
    "AS24940": {"name": "Selectel", "trust_level": "medium", "anycast": False},
}


def is_trusted_asn(asn: str) -> dict:
    """
    Checks if ASN is trusted
    
    Args:
        asn: ASN number (e.g., "AS15169" or "15169")
        
    Returns:
        dict: Trust information or None
    """
    # Extract only the AS number (e.g., from "AS15169 Google LLC" -> "AS15169")
    import re
    match = re.search(r'(AS\d+)', asn.upper())
    if match:
        asn_normalized = match.group(1)
    else:
        # If AS123 pattern not found, try digits only
        digits_match = re.search(r'(\d+)', asn)
        if digits_match:
            asn_normalized = f"AS{digits_match.group(1)}"
        else:
            asn_normalized = asn.upper().strip()
    
    return TRUSTED_ASN.get(asn_normalized)


def get_trust_level(asn: str) -> str:
    """
    Get ASN trust level
    
    Args:
        asn: ASN number
        
    Returns:
        str: "high", "medium", or "low"
    """
    trusted_info = is_trusted_asn(asn)
    if trusted_info:
        return trusted_info.get("trust_level", "low")
    return "low"


