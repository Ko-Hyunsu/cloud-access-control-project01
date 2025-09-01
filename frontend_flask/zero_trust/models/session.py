"""
?�션 ?�이??모델
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict
from models.enums import RiskLevel, SessionStatus


@dataclass
class Session:
    """?�션 ?�보"""
    session_id: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    risk_level: RiskLevel
    ip_address: str
    device_fingerprint: str
    permissions: List[str] = field(default_factory=list)
    is_active: bool = True
    status: SessionStatus = SessionStatus.ACTIVE
    last_activity: Optional[datetime] = None
    extension_count: int = 0
    metadata: Dict = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        """?�셔?�리 변??""
        return {
            'session_id': self.session_id,
            'user_id': self.user_id,
            'created_at': self.created_at.isoformat(),
            'expires_at': self.expires_at.isoformat(),
            'risk_level': self.risk_level.value,
            'ip_address': self.ip_address,
            'device_fingerprint': self.device_fingerprint,
            'permissions': self.permissions,
            'is_active': self.is_active,
            'status': self.status.value,
            'last_activity': self.last_activity.isoformat() if self.last_activity else None,
            'extension_count': self.extension_count,
            'metadata': self.metadata
        }
    
    def is_expired(self) -> bool:
        """?�션 만료 ?��? ?�인"""
        return datetime.utcnow() > self.expires_at
    
    def remaining_time(self) -> float:
        """?��? ?�간 (�?"""
        delta = self.expires_at - datetime.utcnow()
        return max(0, delta.total_seconds())
