"""
Database models for IP check logs
"""
from sqlalchemy import Column, Integer, String, DateTime, Float, Boolean, Text
from sqlalchemy.sql import func
from app.database import Base
import json


class IPCheckLog(Base):
    """Model for storing IP/domain check logs"""
    
    __tablename__ = "ip_check_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    target = Column(String, nullable=False, index=True)  # Source query (IP or domain)
    resolved_ip = Column(String, nullable=True, index=True)  # Resolved IP (can be None for failed)
    risk_score = Column(Float, nullable=True)  # Risk score (0-100), can be None for failed
    risk_level = Column(String, nullable=True)  # safe/suspicious/high, can be None for failed
    success = Column(Boolean, nullable=False, default=True, index=True)  # Request success status
    error_message = Column(String, nullable=True)  # Error message for failed requests
    response_data = Column(Text, nullable=True)  # Full request information in JSON format
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    
    def get_response_data(self):
        """Get response_data as a dictionary"""
        if self.response_data:
            try:
                return json.loads(self.response_data)
            except:
                return {}
        return {}
    
    def set_response_data(self, data: dict):
        """Set response_data from a dictionary"""
        self.response_data = json.dumps(data, ensure_ascii=False)
    
    def __repr__(self):
        return f"<IPCheckLog(id={self.id}, target={self.target}, ip={self.resolved_ip}, success={self.success})>"

