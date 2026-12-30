from pydantic import BaseModel, Field
from typing import Optional


class LogFeatures(BaseModel):
    """
    Standardized feature schema for SENTINEL AI/ML models.
    """

    # Basic log information
    timestamp: float
    source_ip: str
    destination_ip: Optional[str] = None

    # Network features
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    # Authentication / activity features
    failed_attempts: int = Field(default=0, ge=0)
    successful_attempts: int = Field(default=0, ge=0)

    # Request / traffic features
    request_count: int = Field(default=0, ge=0)
    response_size: int = Field(default=0, ge=0)

    # Security-related features
    suspicious: int = Field(default=0, ge=0, le=1)
    unauthorized: int = Field(default=0, ge=0, le=1)

    # Risk information
    risk_score: float = Field(default=0.0, ge=0.0)

    # Context features
    user: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None