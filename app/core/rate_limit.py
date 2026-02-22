"""
Rate limiting and mass-scan protection
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, Tuple
import asyncio


class RateLimiter:
    """Simple in-memory rate limiter"""
    
    def __init__(self):
        self.requests: Dict[str, list] = defaultdict(list)
        self.lock = asyncio.Lock()
    
    async def check_rate_limit(
        self, 
        identifier: str, 
        max_requests: int = 100, 
        window_seconds: int = 60
    ) -> Tuple[bool, int]:
        """
        Check rate limit
        
        Args:
            identifier: Identifier (IP address or API key)
            max_requests: Maximum number of requests
            window_seconds: Time window in seconds
            
        Returns:
            Tuple[bool, int]: (allowed, remaining requests count)
        """
        async with self.lock:
            now = datetime.now()
            window_start = now - timedelta(seconds=window_seconds)
            
            # Clean up old requests
            self.requests[identifier] = [
                req_time for req_time in self.requests[identifier]
                if req_time > window_start
            ]
            
            # Check limit
            request_count = len(self.requests[identifier])
            
            if request_count >= max_requests:
                return False, 0
            
            # Add current request
            self.requests[identifier].append(now)
            
            remaining = max_requests - request_count - 1
            return True, remaining


class MassScanDetector:
    """Mass scan detector"""
    
    def __init__(self):
        self.scan_patterns: Dict[str, list] = defaultdict(list)
        self.lock = asyncio.Lock()
    
    async def detect_mass_scan(
        self,
        client_ip: str,
        target: str,
        max_unique_targets: int = 50,
        window_seconds: int = 300
    ) -> Tuple[bool, int]:
        """
        Mass scan detection
        
        Args:
            client_ip: Client IP address
            target: Target IP/domain to check
            max_unique_targets: Maximum number of unique targets
            window_seconds: Time window in seconds
            
        Returns:
            Tuple[bool, int]: (scan detected, unique targets count)
        """
        async with self.lock:
            now = datetime.now()
            window_start = now - timedelta(seconds=window_seconds)
            
            # Clean up old records
            self.scan_patterns[client_ip] = [
                (target, req_time) for target, req_time in self.scan_patterns[client_ip]
                if req_time > window_start
            ]
            
            # Check unique targets
            unique_targets = set(
                target for target, _ in self.scan_patterns[client_ip]
            )
            
            # Add current target
            unique_targets.add(target)
            self.scan_patterns[client_ip].append((target, now))
            
            target_count = len(unique_targets)
            
            if target_count > max_unique_targets:
                return True, target_count
            
            return False, target_count


# Global instances
rate_limiter = RateLimiter()
mass_scan_detector = MassScanDetector()
