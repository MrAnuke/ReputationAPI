"""
Main FastAPI application file
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.database import init_db
from app.routers import api, admin

from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi import Request
import logging
import os

# Logging configuration to file
log_file = "app.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(log_file, encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# FastAPI instance creation
app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="IP Risk / Reputation API - OSINT service for IP address security analysis",
    docs_url=None, # Disable standard Swagger
    redoc_url=None
)

# List of allowed origins (CORS)
ALLOWED_ORIGINS = ["*"]

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Middleware for adding basic security headers
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # Content-Security-Policy - allow scripts only from our domain and trusted CDNs
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com https://unpkg.com; "
        "img-src 'self' data: https://*.tile.openstreetmap.org https://unpkg.com; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        "connect-src *;"
    )
    return response

# Connect static and templates
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

# Middleware to protect static files from direct access
@app.middleware("http")
async def static_protection(request: Request, call_next):
    path = request.url.path
    if path.startswith("/static/"):
        # Check Sec-Fetch-Dest (modern browsers) or Accept headers for direct document opening
        fetch_dest = request.headers.get("sec-fetch-dest")
        accept = request.headers.get("accept", "")
        
        # If request type is 'document' (opening in new tab/window), return our 404
        if fetch_dest == "document" or "text/html" in accept:
            return templates.TemplateResponse("404.html", {"request": request}, status_code=404)
            
    response = await call_next(request)
    return response

# Include routers
app.include_router(api.router, prefix="/api", tags=["API"])
app.include_router(admin.router, prefix="/ip", tags=["Admin"])


@app.on_event("startup")
async def startup_event():
    """Initialization on application startup"""
    init_db()


@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    """Root endpoint - Landing Page"""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/docs", response_class=HTMLResponse)
async def documentation(request: Request):
    """Documentation page"""
    return templates.TemplateResponse("docs.html", {"request": request})


from datetime import datetime
from app.services.ping import get_services_status

@app.get("/ping", response_class=HTMLResponse)
async def ping_services(request: Request, refresh: bool = False):
    """Monitoring page for external services"""
    services = await get_services_status(force_refresh=refresh)
    return templates.TemplateResponse("ping.html", {
        "request": request,
        "services": services,
        "now": datetime.now()
    })


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "ok"}


from starlette.exceptions import HTTPException as StarletteHTTPException

@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)
    
    if exc.status_code == 401:
        # If unauthorized and trying to access admin panel - redirect to login
        if request.url.path.startswith("/ip/") and request.url.path != "/ip/login":
            from fastapi.responses import RedirectResponse
            return RedirectResponse(url="/ip/login")
            
    return HTMLResponse(content=str(exc.detail), status_code=exc.status_code)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )

