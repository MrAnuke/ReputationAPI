"""
Router for admin panel
"""
from fastapi import APIRouter, Depends, Request, Query
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import desc, delete
from app.database import get_db
from app.models.logs import IPCheckLog
from app.core.security import verify_admin
from app.core.config import settings
from app.core.emergency import get_emergency_mode, set_emergency_mode
import os

router = APIRouter()

# Jinja2 templates configuration
templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
templates = Jinja2Templates(directory=templates_dir)


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Display login page"""
    # If already authorized - redirect to panel
    if request.cookies.get("admin_session") == f"{settings.ADMIN_USERNAME}_active_session":
        from fastapi.responses import RedirectResponse
        return RedirectResponse(url="/ip/AdminPanel")
    return templates.TemplateResponse("login.html", {"request": request})

@router.post("/login")
async def login(request: Request):
    """Process login"""
    try:
        data = await request.json()
        username = data.get("username")
        password = data.get("password")
    except:
        return JSONResponse(status_code=400, content={"success": False, "error": "Invalid data format"})

    if username == settings.ADMIN_USERNAME and password == settings.ADMIN_PASSWORD:
        response = JSONResponse(content={"success": True})
        # Set secure session cookie
        response.set_cookie(
            key="admin_session", 
            value=f"{settings.ADMIN_USERNAME}_active_session",
            httponly=True,   # XSS protection
            secure=False,    # Should be True in production (HTTPS)
            samesite="lax",
            max_age=3600 * 12 # 12 hours
        )
        return response
    
    return JSONResponse(status_code=401, content={"success": False, "error": "Invalid credentials"})

@router.get("/logout")
async def logout():
    """Logout from system"""
    from fastapi.responses import RedirectResponse
    response = RedirectResponse(url="/ip/login")
    response.delete_cookie("admin_session")
    return response

@router.get("/AdminPanel", response_class=HTMLResponse)
async def admin_panel(
    request: Request,
    filter_type: str = Query("all", description="Filter: all, success, failed"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    credentials = Depends(verify_admin),
    db: Session = Depends(get_db)
):
    """
    Admin panel with pagination
    """
    # Base query
    query = db.query(IPCheckLog)
    
    # Apply filters
    if filter_type == "success":
        query = query.filter(IPCheckLog.success == True)
    elif filter_type == "failed":
        query = query.filter(IPCheckLog.success == False)
    
    # Total record count for pagination
    total_logs_count = query.count()
    total_pages = (total_logs_count + page_size - 1) // page_size
    
    # Paginated query
    logs = query.order_by(desc(IPCheckLog.timestamp)) \
                .offset((page - 1) * page_size) \
                .limit(page_size) \
                .all()
    
    # Global statistics
    total_checks = db.query(IPCheckLog).count()
    successful_checks = db.query(IPCheckLog).filter(IPCheckLog.success == True).count()
    failed_checks = db.query(IPCheckLog).filter(IPCheckLog.success == False).count()

    # --- Collect data for charts ---
    from sqlalchemy import func
    from datetime import datetime, timedelta

    # 1. Requests by day (last 10 days)
    last_10_days = datetime.utcnow() - timedelta(days=9)
    daily_stats = db.query(
        func.date(IPCheckLog.timestamp).label('date'),
        func.count(IPCheckLog.id).label('count')
    ).filter(IPCheckLog.timestamp >= last_10_days).group_by(func.date(IPCheckLog.timestamp)).all()
    
    chart_daily_labels = [str(d.date) for d in daily_stats]
    chart_daily_data = [d.count for d in daily_stats]

    # 2. Risk level distribution
    risk_stats = db.query(
        IPCheckLog.risk_level,
        func.count(IPCheckLog.id)
    ).filter(IPCheckLog.success == True).group_by(IPCheckLog.risk_level).all()
    
    chart_risk_labels = [str(r[0]).capitalize() if r[0] else "Unknown" for r in risk_stats]
    chart_risk_data = [r[1] for r in risk_stats]

    # Format data for template
    logs_data = [
        {
            "id": log.id,
            "target": log.target,
            "resolved_ip": log.resolved_ip or "N/A",
            "risk_score": log.risk_score,
            "risk_level": log.risk_level or "N/A",
            "success": log.success,
            "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S") if log.timestamp else ""
        }
        for log in logs
    ]
    
    # Get current emergency mode status
    emergency_mode = get_emergency_mode() or settings.EMERGENCY_MODE
    
    return templates.TemplateResponse(
        "admin.html",
        {
            "request": request,
            "logs": logs_data,
            "total_checks": total_checks,
            "successful_checks": successful_checks,
            "failed_checks": failed_checks,
            "filter_type": filter_type,
            "emergency_mode": emergency_mode,
            "current_page": page,
            "total_pages": total_pages,
            "chart_data": {
                "daily": {"labels": chart_daily_labels, "data": chart_daily_data},
                "risk": {"labels": chart_risk_labels, "data": chart_risk_data}
            }
        }
    )


@router.get("/AdminPanel/api/log/{log_id}", response_class=JSONResponse)
async def get_log_details(
    log_id: int,
    credentials = Depends(verify_admin),
    db: Session = Depends(get_db)
):
    """
    Get detailed information about a request
    
    Args:
        log_id: Log record ID
        credentials: Credentials (validated via verify_admin)
        db: Database session
        
    Returns:
        JSONResponse: Detailed request information
    """
    log = db.query(IPCheckLog).filter(IPCheckLog.id == log_id).first()
    
    if not log:
        return JSONResponse(
            status_code=404,
            content={"error": "Record not found"}
        )
    
    # Get full information
    response_data = log.get_response_data()
    
    result = {
        "id": log.id,
        "target": log.target,
        "resolved_ip": log.resolved_ip,
        "risk_score": log.risk_score,
        "risk_level": log.risk_level,
        "success": log.success,
        "error_message": log.error_message,
        "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        "response_data": response_data
    }
    
    return JSONResponse(content=result)


@router.post("/AdminPanel/api/clear-logs", response_class=JSONResponse)
async def clear_logs(
    credentials = Depends(verify_admin),
    db: Session = Depends(get_db)
):
    """
    Clear all logs
    
    Args:
        credentials: Credentials (validated via verify_admin)
        db: Database session
        
    Returns:
        JSONResponse: Operation result
    """
    try:
        deleted_count = db.query(IPCheckLog).delete()
        db.commit()
        
        return JSONResponse(content={
            "success": True,
            "message": f"Deleted records: {deleted_count}",
            "deleted_count": deleted_count
        })
    except Exception as e:
        db.rollback()
        return JSONResponse(
            status_code=500,
            content={"success": False, "error": str(e)}
        )


@router.get("/AdminPanel/api/emergency-mode", response_class=JSONResponse)
async def get_emergency_mode_status(
    credentials = Depends(verify_admin)
):
    """
    Get emergency mode status
    
    Args:
        credentials: Credentials (validated via verify_admin)
        
    Returns:
        JSONResponse: Emergency mode status
    """
    emergency_mode = get_emergency_mode() or settings.EMERGENCY_MODE
    
    return JSONResponse(content={
        "emergency_mode": emergency_mode
    })


@router.get("/AdminPanel/api/logs-table", response_class=JSONResponse)
async def get_logs_table_api(
    filter_type: str = Query("all"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    credentials = Depends(verify_admin),
    db: Session = Depends(get_db)
):
    """API to get logs (for AJAX pagination)"""
    query = db.query(IPCheckLog)
    if filter_type == "success":
        query = query.filter(IPCheckLog.success == True)
    elif filter_type == "failed":
        query = query.filter(IPCheckLog.success == False)
    
    total_logs_count = query.count()
    total_pages = (total_logs_count + page_size - 1) // page_size
    
    logs = query.order_by(desc(IPCheckLog.timestamp)) \
                .offset((page - 1) * page_size) \
                .limit(page_size) \
                .all()
    
    logs_data = [
        {
            "id": log.id,
            "target": log.target,
            "resolved_ip": log.resolved_ip or "N/A",
            "risk_score": log.risk_score,
            "risk_level": log.risk_level or "N/A",
            "success": log.success,
            "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S") if log.timestamp else ""
        }
        for log in logs
    ]
    
    return JSONResponse(content={
        "logs": logs_data,
        "current_page": page,
        "total_pages": total_pages,
        "total_count": total_logs_count
    })


@router.get("/AdminPanel/api/terminal", response_class=JSONResponse)
async def get_terminal_logs(
    lines: int = Query(50, ge=1, le=500),
    credentials = Depends(verify_admin)
):
    """API to get system logs from app.log file"""
    log_path = "app.log"
    if not os.path.exists(log_path):
        return JSONResponse(content={"logs": ["Log file not found yet. Start using the API to generate logs."]})
    
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            all_lines = f.readlines()
            last_lines = all_lines[-lines:]
            # Clean up trailing newlines
            last_lines = [line.strip() for line in last_lines]
            return JSONResponse(content={"logs": last_lines})
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/AdminPanel/api/emergency-mode", response_class=JSONResponse)
async def toggle_emergency_mode(
    request: Request,
    credentials = Depends(verify_admin)
):
    """
    Toggle emergency mode
    
    Args:
        request: FastAPI Request (to get JSON body)
        credentials: Credentials (validated via verify_admin)
        
    Returns:
        JSONResponse: Operation result
    """
    try:
        body = await request.json()
        enabled = bool(body.get("enabled", False))
    except:
        enabled = False
    
    set_emergency_mode(enabled)
    emergency_mode = get_emergency_mode()
    
    return JSONResponse(content={
        "success": True,
        "emergency_mode": emergency_mode,
        "message": "Emergency mode " + ("enabled" if enabled else "disabled")
    })
