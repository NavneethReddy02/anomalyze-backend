from enum import Enum
from typing import Optional
from pydantic import BaseModel, Extra
from sqlalchemy import Column, Integer, String, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from .database import Base

class ActionType(str, Enum):
    BROWSER_CRAWL = "BROWSER_CRAWL"
    SPIDER = "SPIDER"
    PASSIVE_WAIT = "PASSIVE_WAIT"
    ACTIVE_SCAN = "ACTIVE_SCAN"
    RUN_NUCLEI = "RUN_NUCLEI"
    VERIFY_SQLI = "VERIFY_SQLI"
    RUN_XSS_AGENT = "RUN_XSS_AGENT"
    LOGIN = "LOGIN"
    INTERACTIVE_FUZZ = "INTERACTIVE_FUZZ"
    FINISH = "FINISH"

class Decision(BaseModel):
    type: ActionType
    reason: str
    target: Optional[str] = None  # Optional target URL for verification actions
    
    class Config:
        extra = "ignore"  # Ignore extra fields from LLM output

class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True, index=True)
    target_url = Column(String, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    vulnerabilities = relationship("Vulnerability", back_populates="scan")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    description = Column(String)
    severity = Column(String)
    scan_id = Column(Integer, ForeignKey("scan_results.id"))
    scan = relationship("ScanResult", back_populates="vulnerabilities")