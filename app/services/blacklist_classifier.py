"""
Classification of blacklists by threat types
"""
BLACKLIST_TYPES = {
    # Reputation blacklists (general reputation)
    "Spamhaus": {
        "type": "reputation",
        "severity": "high",
        "weight": 30,
        "description": "General reputation blacklist"
    },
    "Blocklist.de": {
        "type": "reputation",
        "severity": "high",
        "weight": 25,
        "description": "General reputation blacklist"
    },
    "Barracuda": {
        "type": "reputation",
        "severity": "medium",
        "weight": 20,
        "description": "Reputation-based blacklist"
    },
    
    # Malware & Botnet blacklists
    "FeodoTracker": {
        "type": "malware",
        "severity": "high",
        "weight": 40,
        "description": "Feodo Tracker (Botnet C2)"
    },
    "SSLBL": {
        "type": "malware",
        "severity": "high",
        "weight": 35,
        "description": "SSL Blacklist (Botnet indicator)"
    },
    
    # Attack & Brute-force
    "GreenSnow": {
        "type": "attack",
        "severity": "high",
        "weight": 30,
        "description": "Mass scanning and brute-force tracking"
    },
    "DroneBL": {
        "type": "attack",
        "severity": "medium",
        "weight": 20,
        "description": "Abuse and botnet tracking"
    },

    # Spam blacklists
    "SURBL": {
        "type": "spam",
        "severity": "medium",
        "weight": 15,
        "description": "Spam URI blacklist"
    },
    "SpamCop": {
        "type": "spam",
        "severity": "high",
        "weight": 25,
        "description": "Spam reporting service"
    },
    "SORBS": {
        "type": "spam",
        "severity": "medium",
        "weight": 15,
        "description": "Spam and open relay database"
    },
    "StopForumSpam": {
        "type": "spam",
        "severity": "medium",
        "weight": 20,
        "description": "Forum spam and abuse active reporter"
    },
}


def classify_blacklist(blacklist_name: str) -> dict:
    """
    Classify blacklist by threat type
    
    Args:
        blacklist_name: Blacklist name
        
    Returns:
        dict: Information about the blacklist type or None
    """
    return BLACKLIST_TYPES.get(blacklist_name, {
        "type": "reputation",
        "severity": "medium",
        "weight": 15,
        "description": "Unknown blacklist"
    })


def get_blacklist_weight(blacklist_name: str) -> int:
    """
    Get blacklist weight for risk score calculation
    
    Args:
        blacklist_name: Blacklist name
        
    Returns:
        int: Blacklist weight
    """
    return classify_blacklist(blacklist_name).get("weight", 15)


def categorize_blacklists(blacklists: list) -> dict:
    """
    Categorize a list of blacklists by type
    
    Args:
        blacklists: List of blacklist names
        
    Returns:
        dict: Categorized blacklists
    """
    categorized = {
        "reputation": [],
        "spam": [],
        "malware": [],
        "attack": []
    }
    
    for bl in blacklists:
        bl_info = classify_blacklist(bl)
        bl_type = bl_info.get("type", "reputation")
        if bl_type in categorized:
            categorized[bl_type].append({
                "name": bl,
                "severity": bl_info.get("severity"),
                "weight": bl_info.get("weight"),
                "description": bl_info.get("description")
            })
    
    return categorized


