"""
Security and authentication module
"""
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from app.core.config import settings

from fastapi import Request

def verify_admin(request: Request) -> bool:
    """
    Check administrator session via cookies
    
    Args:
        request: FastAPI Request
        
    Returns:
        bool: True if session is valid
        
    Raises:
        HTTPException: If user is not authorized
    """
    # Get session from cookies
    session = request.cookies.get("admin_session")
    
    # In a real app, this should involve DB or JWT verification.
    # For the current implementation, we check against a simple token
    # set during login.
    expected_token = f"{settings.ADMIN_USERNAME}_active_session"
    
    if session != expected_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization required",
            headers={"Location": "/ip/login"},
        )
    
    return True
