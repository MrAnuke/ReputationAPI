"""
Service for caching check results
"""
import time
from typing import Dict, Any, Optional
from app.core.config import settings

class AsyncCache:
    def __init__(self, ttl: int = settings.CACHE_TTL, max_size: int = settings.CACHE_MAX_SIZE):
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.ttl = ttl
        self.max_size = max_size

    def get(self, key: str) -> Optional[Any]:
        """Get value from cache"""
        if key not in self.cache:
            return None
        
        entry = self.cache[key]
        if time.time() - entry["timestamp"] > self.ttl:
            # TTL expired
            del self.cache[key]
            return None
        
        return entry["data"]

    def set(self, key: str, data: Any):
        """Write value to cache"""
        # If cache is full, remove old entries (simplest way: clear all or one by one)
        if len(self.cache) >= self.max_size:
            # Remove oldest entry (or just part of it)
            # For simplicity, remove one (first in iterator)
            it = iter(self.cache)
            del self.cache[next(it)]
            
        self.cache[key] = {
            "data": data,
            "timestamp": time.time()
        }

    def clear(self):
        """Clear the entire cache"""
        self.cache.clear()

# Global cache instance
ip_cache = AsyncCache()
