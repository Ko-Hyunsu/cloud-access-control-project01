"""
?�근 컨텍?�트 ?�이??모델
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Dict


@dataclass
class AccessContext:
    """?�근 ?�청 컨텍?�트"""
    user_id: str
    source_ip: str
    access_time: datetime
    location: Optional[str] = None
    device_id: Optional[str] = None
    user_agent: Optional[str] = None
    requested_resource: Optional[str] = None
    authentication_method: Optional[str] = None
    vpn_connected: bool = False
    session_id: Optional[str] = None
    request_id: Optional[str] = None
    
    def to_dict(self) -> Dict:
        """?�셔?�리 변??""
        return {
            'user_id': self.user_id,
            'source_ip': self.source_ip,
            'access_time': self.access_time.isoformat(),
            'location': self.location,
            'device_id': self.device_id,
            'user_agent': self.user_agent,
            'requested_resource': self.requested_resource,
            'authentication_method': self.authentication_method,
            'vpn_connected': self.vpn_connected,
            'session_id': self.session_id,
            'request_id': self.request_id
        }


@dataclass
class DeviceContext:
    """?�바?�스 컨텍?�트"""
    device_id: str
    os_type: Optional[str] = None
    os_version: Optional[str] = None
    browser: Optional[str] = None
    browser_version: Optional[str] = None
    screen_resolution: Optional[str] = None
    timezone: Optional[str] = None
    language: Optional[str] = None
    platform: Optional[str] = None
    mobile: bool = False
    
    def to_dict(self) -> Dict:
        return {
            'device_id': self.device_id,
            'os_type': self.os_type,
            'os_version': self.os_version,
            'browser': self.browser,
            'browser_version': self.browser_version,
            'screen_resolution': self.screen_resolution,
            'timezone': self.timezone,
            'language': self.language,
            'platform': self.platform,
            'mobile': self.mobile
        }
