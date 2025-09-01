"""
?�바?�스 ?�로?�일�??�비??
"""

import json
import hashlib
from typing import Dict, Optional
from datetime import datetime

from repositories.dynamodb_repository import DynamoDBRepository
from repositories.redis_repository import RedisRepository
from utils.logger import get_logger
from config.constants import DEVICE_TRUST_ADJUSTMENTS

logger = get_logger(__name__)


class DeviceProfile:
    """?�바?�스 ?�로?�일"""
    
    def __init__(self, device_id: str):
        self.device_id = device_id
        self.os_type = None
        self.os_version = None
        self.browser = None
        self.browser_version = None
        self.screen_resolution = None
        self.timezone = None
        self.language = None
        self.platform = None
        self.plugins = []
        self.fonts = []
        self.canvas_fingerprint = None
        self.webgl_fingerprint = None
        self.trust_score = 50  # 기본 ?�뢰 ?�수
        self.first_seen = datetime.utcnow()
        self.last_seen = datetime.utcnow()
        self.access_count = 0
        self.failed_auth_count = 0
        self.suspicious_activity_count = 0
    
    def calculate_fingerprint(self) -> str:
        """?�바?�스 지�?계산"""
        data = {
            'os': f"{self.os_type}_{self.os_version}",
            'browser': f"{self.browser}_{self.browser_version}",
            'screen': self.screen_resolution,
            'timezone': self.timezone,
            'language': self.language,
            'platform': self.platform,
            'plugins': ','.join(sorted(self.plugins)) if self.plugins else '',
            'canvas': self.canvas_fingerprint,
            'webgl': self.webgl_fingerprint
        }
        
        fingerprint_string = json.dumps(data, sort_keys=True)
        return hashlib.sha256(fingerprint_string.encode()).hexdigest()
    
    def update_trust_score(self, event_type: str):
        """?�바?�스 ?�뢰 ?�수 ?�데?�트"""
        adjustment = DEVICE_TRUST_ADJUSTMENTS.get(event_type, 0)
        self.trust_score = max(0, min(100, self.trust_score + adjustment))
        
        logger.debug(f"?�바?�스 {self.device_id} ?�뢰 ?�수 ?�데?�트: {self.trust_score} ({event_type})")
    
    def to_dict(self) -> Dict:
        """?�셔?�리 변??""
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
            'plugins': self.plugins,
            'fonts': self.fonts,
            'canvas_fingerprint': self.canvas_fingerprint,
            'webgl_fingerprint': self.webgl_fingerprint,
            'trust_score': self.trust_score,
            'first_seen': self.first_seen.isoformat(),
            'last_seen': self.last_seen.isoformat(),
            'access_count': self.access_count,
            'failed_auth_count': self.failed_auth_count,
            'suspicious_activity_count': self.suspicious_activity_count,
            'fingerprint': self.calculate_fingerprint()
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'DeviceProfile':
        """?�셔?�리?�서 객체 ?�성"""
        profile = cls(data['device_id'])
        
        profile.os_type = data.get('os_type')
        profile.os_version = data.get('os_version')
        profile.browser = data.get('browser')
        profile.browser_version = data.get('browser_version')
        profile.screen_resolution = data.get('screen_resolution')
        profile.timezone = data.get('timezone')
        profile.language = data.get('language')
        profile.platform = data.get('platform')
        profile.plugins = data.get('plugins', [])
        profile.fonts = data.get('fonts', [])
        profile.canvas_fingerprint = data.get('canvas_fingerprint')
        profile.webgl_fingerprint = data.get('webgl_fingerprint')
        profile.trust_score = data.get('trust_score', 50)
        profile.access_count = data.get('access_count', 0)
        profile.failed_auth_count = data.get('failed_auth_count', 0)
        profile.suspicious_activity_count = data.get('suspicious_activity_count', 0)
        
        if data.get('first_seen'):
            profile.first_seen = datetime.fromisoformat(data['first_seen'])
        if data.get('last_seen'):
            profile.last_seen = datetime.fromisoformat(data['last_seen'])
        
        return profile


class DeviceProfiler:
    """?�바?�스 ?�로?�일�?관�?""
    
    def __init__(self):
        self.db_repo = DynamoDBRepository('DeviceProfiles')
        self.redis_repo = RedisRepository()
    
    def get_or_create_profile(self, device_id: Optional[str], device_info: Dict) -> DeviceProfile:
        """?�바?�스 ?�로?�일 조회 ?�는 ?�성"""
        if not device_id:
            device_id = self._generate_device_id(device_info)
        
        # 캐시?�서 조회
        cached_profile = self._get_cached_profile(device_id)
        if cached_profile:
            return cached_profile
        
        # DB?�서 조회
        profile_data = self.db_repo.get_item({'device_id': device_id})
        
        if profile_data:
            profile = DeviceProfile.from_dict(profile_data)
            profile.last_seen = datetime.utcnow()
            profile.access_count += 1
        else:
            # ???�로?�일 ?�성
            profile = self._create_profile(device_id, device_info)
        
        # ?�데?�트 �??�??
        self._update_profile_from_info(profile, device_info)
        self.save_profile(profile)
        
        return profile
    
    def _create_profile(self, device_id: str, device_info: Dict) -> DeviceProfile:
        """???�바?�스 ?�로?�일 ?�성"""
        profile = DeviceProfile(device_id)
        
        # User-Agent ?�싱
        user_agent = device_info.get('user_agent', '')
        if user_agent:
            parsed = self._parse_user_agent(user_agent)
            profile.os_type = parsed.get('os')
            profile.os_version = parsed.get('os_version')
            profile.browser = parsed.get('browser')
            profile.browser_version = parsed.get('browser_version')
            profile.platform = parsed.get('platform')
        
        # 기�? ?�보
        profile.screen_resolution = device_info.get('screen_resolution')
        profile.timezone = device_info.get('timezone')
        profile.language = device_info.get('language')
        profile.plugins = device_info.get('plugins', [])
        profile.fonts = device_info.get('fonts', [])
        profile.canvas_fingerprint = device_info.get('canvas_fingerprint')
        profile.webgl_fingerprint = device_info.get('webgl_fingerprint')
        
        logger.info(f"???�바?�스 ?�로?�일 ?�성: {device_id}")
        
        return profile
    
    def _update_profile_from_info(self, profile: DeviceProfile, device_info: Dict):
        """?�바?�스 ?�보�??�로?�일 ?�데?�트"""
        # 변�?감�?
        changes = []
        
        if device_info.get('screen_resolution') and profile.screen_resolution != device_info['screen_resolution']:
            changes.append('screen_resolution')
            profile.screen_resolution = device_info['screen_resolution']
        
        if device_info.get('timezone') and profile.timezone != device_info['timezone']:
            changes.append('timezone')
            profile.timezone = device_info['timezone']
        
        if device_info.get('language') and profile.language != device_info['language']:
            changes.append('language')
            profile.language = device_info['language']
        
        # 변경사??�� 많으�??�심?�러???�동?�로 간주
        if len(changes) > 2:
            profile.suspicious_activity_count += 1
            profile.update_trust_score('suspicious_activity')
            logger.warning(f"?�바?�스 {profile.device_id}?�서 ?�수 ?�성 변�?감�?: {changes}")
    
    def save_profile(self, profile: DeviceProfile):
        """?�로?�일 ?�??""
        profile_data = profile.to_dict()
        
        # DynamoDB ?�??
        self.db_repo.put_item(profile_data)
        
        # Redis 캐싱 (1?�간)
        cache_key = f"device_profile:{profile.device_id}"
        self.redis_repo.set(cache_key, profile_data, ttl=3600)
    
    def update_auth_result(self, device_id: str, success: bool):
        """?�증 결과 ?�데?�트"""
        profile = self.get_or_create_profile(device_id, {})
        
        if success:
            profile.update_trust_score('successful_auth')
        else:
            profile.failed_auth_count += 1
            profile.update_trust_score('failed_auth')
            
            # ?�속 ?�패 체크
            if profile.failed_auth_count > 5:
                profile.update_trust_score('suspicious_activity')
        
        self.save_profile(profile)
    
    def mark_suspicious_activity(self, device_id: str, activity_type: str):
        """?�심?�러???�동 기록"""
        profile = self.get_or_create_profile(device_id, {})
        
        profile.suspicious_activity_count += 1
        profile.update_trust_score('suspicious_activity')
        
        # ?�동 로그
        activity_log = {
            'timestamp': datetime.utcnow().isoformat(),
            'type': activity_type
        }
        
        # Redis???�동 로그 ?�??
        log_key = f"device_activity:{device_id}"
        self.redis_repo.lpush(log_key, activity_log)
        self.redis_repo.ltrim(log_key, 0, 99)  # 최근 100개만 ?��?
        self.redis_repo.expire(log_key, 86400 * 7)  # 7????만료
        
        self.save_profile(profile)
        
        logger.warning(f"?�바?�스 {device_id} ?�심?�러???�동: {activity_type}")
    
    def _get_cached_profile(self, device_id: str) -> Optional[DeviceProfile]:
        """캐시?�서 ?�로?�일 조회"""
        cache_key = f"device_profile:{device_id}"
        cached = self.redis_repo.get(cache_key)
        
        if cached:
            try:
                data = json.loads(cached) if isinstance(cached, str) else cached
                return DeviceProfile.from_dict(data)
            except (json.JSONDecodeError, KeyError):
                return None
        
        return None
    
    def _generate_device_id(self, device_info: Dict) -> str:
        """?�바?�스 ID ?�성"""
        # 주요 ?�성?�을 조합?�여 ID ?�성
        id_components = [
            device_info.get('user_agent', ''),
            device_info.get('screen_resolution', ''),
            device_info.get('timezone', ''),
            device_info.get('language', ''),
            device_info.get('platform', ''),
            device_info.get('canvas_fingerprint', ''),
            device_info.get('webgl_fingerprint', '')
        ]
        
        id_string = '|'.join(str(c) for c in id_components if c)
        return hashlib.sha256(id_string.encode()).hexdigest()[:32]
    
    def _parse_user_agent(self, user_agent: str) -> Dict:
        """User-Agent 문자???�싱"""
        # 간단???�싱 (?�제로는 user-agents ?�이브러�??�용 권장)
        result = {}
        
        # OS 감�?
        if 'Windows' in user_agent:
            result['os'] = 'Windows'
            if 'Windows NT 10.0' in user_agent:
                result['os_version'] = '10'
            elif 'Windows NT 6.1' in user_agent:
                result['os_version'] = '7'
        elif 'Mac OS X' in user_agent:
            result['os'] = 'macOS'
        elif 'Linux' in user_agent:
            result['os'] = 'Linux'
        elif 'Android' in user_agent:
            result['os'] = 'Android'
        elif 'iOS' in user_agent or 'iPhone' in user_agent:
            result['os'] = 'iOS'
        
        # 브라?��? 감�?
        if 'Chrome' in user_agent and 'Edg' not in user_agent:
            result['browser'] = 'Chrome'
        elif 'Firefox' in user_agent:
            result['browser'] = 'Firefox'
        elif 'Safari' in user_agent and 'Chrome' not in user_agent:
            result['browser'] = 'Safari'
        elif 'Edg' in user_agent:
            result['browser'] = 'Edge'
        
        # ?�랫??
        if 'Mobile' in user_agent:
            result['platform'] = 'Mobile'
        elif 'Tablet' in user_agent:
            result['platform'] = 'Tablet'
        else:
            result['platform'] = 'Desktop'
        
        return result
