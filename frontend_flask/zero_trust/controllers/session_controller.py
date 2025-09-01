"""
?�션 관�?컨트롤러
"""

import hashlib
import os
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from models.session import Session
from models.enums import RiskLevel, SessionStatus
from repositories.dynamodb_repository import DynamoDBRepository
from repositories.redis_repository import RedisRepository
from utils.logger import get_logger
from utils.metrics import MetricsPublisher
from config.constants import SESSION_DURATIONS

logger = get_logger(__name__)


class SessionManager:
    """리스???�응???�션 관�?""
    
    def __init__(self):
        self.redis_repo = RedisRepository()
        self.db_repo = DynamoDBRepository('UserSessions')
        self.metrics = MetricsPublisher()
        self.session_durations = SESSION_DURATIONS
        
    def create_session(self, 
                      user_id: str,
                      risk_level: RiskLevel,
                      ip_address: str,
                      device_fingerprint: str,
                      permissions: List[str]) -> Optional[Session]:
        """
        ???�션 ?�성
        
        Args:
            user_id: ?�용??ID
            risk_level: 계산???�험 ?�벨
            ip_address: ?�라?�언??IP
            device_fingerprint: ?�바?�스 지�?
            permissions: 부?�할 권한 목록
        """
        if risk_level == RiskLevel.CRITICAL:
            logger.warning(f"?�션 ?�성 거�?: ?�용??{user_id}, ?�험 ?�벨 CRITICAL")
            self.metrics.publish('SessionDenied', 1, dimensions={'Reason': 'CRITICAL_RISK'})
            return None
        
        # 기존 ?�션 ??체크
        existing_sessions = self.get_user_sessions(user_id)
        max_sessions = int(os.environ.get('MAX_SESSIONS_PER_USER', 5))
        
        if len(existing_sessions) >= max_sessions:
            # 가???�래???�션 종료
            oldest = min(existing_sessions, key=lambda x: x.get('created_at', ''))
            self.revoke_session(oldest['session_id'], "Max sessions exceeded")
        
        # ?�션 ID ?�성
        session_id = self._generate_session_id(user_id, device_fingerprint)
        
        # ?�션 만료 ?�간 계산
        duration_hours = self.session_durations[risk_level]
        created_at = datetime.utcnow()
        expires_at = created_at + timedelta(hours=duration_hours)
        
        # ?�션 객체 ?�성
        session = Session(
            session_id=session_id,
            user_id=user_id,
            created_at=created_at,
            expires_at=expires_at,
            risk_level=risk_level,
            ip_address=ip_address,
            device_fingerprint=device_fingerprint,
            permissions=permissions,
            is_active=True,
            status=SessionStatus.ACTIVE
        )
        
        # DynamoDB???�??
        self.db_repo.put_item(session.to_dict())
        
        # Redis??캐싱 (빠른 조회??
        cache_key = f"session:{session_id}"
        self.redis_repo.set(
            cache_key,
            session.to_dict(),
            ttl=int(duration_hours * 3600)
        )
        
        # ?�용?�별 ?�성 ?�션 추적
        user_sessions_key = f"user_sessions:{user_id}"
        self.redis_repo.sadd(user_sessions_key, session_id)
        self.redis_repo.expire(user_sessions_key, 86400)  # 24?�간 ??만료
        
        # 메트�?발행
        self.metrics.publish_session_metrics('CREATED', risk_level.value)
        
        logger.info(f"?�션 ?�성: {session_id}, ?�용?? {user_id}, 만료: {expires_at}")
        return session
    
    def validate_session(self, session_id: str, ip_address: str, device_fingerprint: str) -> Tuple[bool, Optional[Dict]]:
        """
        ?�션 ?�효??검�?
        
        Returns:
            (is_valid, session_data or error_info)
        """
        # Redis?�서 먼�? 조회 (캐시)
        cache_key = f"session:{session_id}"
        cached_session = self.redis_repo.get(cache_key)
        
        if cached_session:
            session_data = json.loads(cached_session) if isinstance(cached_session, str) else cached_session
        else:
            # DynamoDB?�서 조회
            session_data = self.db_repo.get_item({'session_id': session_id})
            if not session_data:
                return False, {'reason': 'Session not found'}
        
        # 만료 ?�간 체크
        expires_at = datetime.fromisoformat(session_data['expires_at'])
        if datetime.utcnow() > expires_at:
            self.revoke_session(session_id, "Session expired")
            return False, {'reason': 'Session expired'}
        
        # IP 주소 변�?감�?
        if session_data['ip_address'] != ip_address:
            logger.warning(f"?�션 {session_id}: IP 주소 변�?감�?")
            # ?�험 ?�벨???�른 처리
            if session_data['risk_level'] in ['HIGH', 'MEDIUM']:
                self.revoke_session(session_id, "IP address changed")
                return False, {'reason': 'IP address changed'}
        
        # ?�바?�스 지�?변�?감�?
        if session_data['device_fingerprint'] != device_fingerprint:
            logger.warning(f"?�션 {session_id}: ?�바?�스 변�?감�?")
            self.revoke_session(session_id, "Device fingerprint changed")
            return False, {'reason': 'Device fingerprint changed'}
        
        # ?�성 ?�태 체크
        if not session_data.get('is_active', True):
            return False, {'reason': 'Session is not active'}
        
        # 마�?�??�동 ?�간 ?�데?�트
        self.update_last_activity(session_id)
        
        # 메트�?발행
        self.metrics.publish_session_metrics('VALIDATED', session_data['risk_level'])
        
        return True, session_data
    
    def revoke_session(self, session_id: str, reason: str = "Manual revocation"):
        """?�션 즉시 ?�수"""
        try:
            # DynamoDB ?�데?�트
            update_data = {
                'is_active': False,
                'status': SessionStatus.REVOKED.value,
                'revoked_at': datetime.utcnow().isoformat(),
                'revocation_reason': reason
            }
            self.db_repo.update_item({'session_id': session_id}, update_data)
            
            # Redis?�서 ?�거
            cache_key = f"session:{session_id}"
            self.redis_repo.delete(cache_key)
            
            # ?�용???�션 목록?�서 ?�거
            session_data = self.db_repo.get_item({'session_id': session_id})
            if session_data:
                user_sessions_key = f"user_sessions:{session_data['user_id']}"
                self.redis_repo.srem(user_sessions_key, session_id)
            
            # 메트�?발행
            self.metrics.publish_session_metrics('REVOKED')
            
            logger.info(f"?�션 ?�수: {session_id}, ?�유: {reason}")
            
        except Exception as e:
            logger.error(f"?�션 ?�수 ?�패: {str(e)}")
    
    def extend_session(self, session_id: str, additional_hours: int) -> bool:
        """?�션 ?�간 ?�장"""
        try:
            # ?�재 ?�션 ?�보 조회
            session_data = self.db_repo.get_item({'session_id': session_id})
            if not session_data:
                return False
            
            # ?�장 ?�수 체크
            extension_count = session_data.get('extension_count', 0)
            max_extensions = int(os.environ.get('MAX_SESSION_EXTENSIONS', 2))
            
            if extension_count >= max_extensions:
                logger.warning(f"?�션 {session_id}: 최�? ?�장 ?�수 초과")
                return False
            
            # ?�로??만료 ?�간 계산
            current_expires = datetime.fromisoformat(session_data['expires_at'])
            new_expires = current_expires + timedelta(hours=additional_hours)
            
            # 최�? ?�션 ?�간 ?�한
            max_session_hours = 24
            created_at = datetime.fromisoformat(session_data['created_at'])
            if (new_expires - created_at).total_seconds() > max_session_hours * 3600:
                new_expires = created_at + timedelta(hours=max_session_hours)
            
            # DynamoDB ?�데?�트
            update_data = {
                'expires_at': new_expires.isoformat(),
                'extension_count': extension_count + 1,
                'last_extended_at': datetime.utcnow().isoformat()
            }
            self.db_repo.update_item({'session_id': session_id}, update_data)
            
            # Redis 캐시 ?�데?�트
            cache_key = f"session:{session_id}"
            session_data.update(update_data)
            new_ttl = int((new_expires - datetime.utcnow()).total_seconds())
            self.redis_repo.set(cache_key, session_data, ttl=new_ttl)
            
            logger.info(f"?�션 ?�장: {session_id}, ??만료 ?�간: {new_expires}")
            return True
            
        except Exception as e:
            logger.error(f"?�션 ?�장 ?�패: {str(e)}")
            return False
    
    def get_session(self, session_id: str) -> Optional[Dict]:
        """?�션 ?�보 조회"""
        # Redis 캐시 ?�인
        cache_key = f"session:{session_id}"
        cached = self.redis_repo.get(cache_key)
        
        if cached:
            return json.loads(cached) if isinstance(cached, str) else cached
        
        # DynamoDB?�서 조회
        return self.db_repo.get_item({'session_id': session_id})
    
    def get_user_sessions(self, user_id: str) -> List[Dict]:
        """?�용?�의 모든 ?�성 ?�션 조회"""
        # Redis?�서 ?�션 ID 목록 조회
        user_sessions_key = f"user_sessions:{user_id}"
        session_ids = self.redis_repo.smembers(user_sessions_key)
        
        active_sessions = []
        for session_id in session_ids:
            session = self.get_session(session_id)
            if session and session.get('is_active', False):
                active_sessions.append(session)
        
        # Redis???�으�?DynamoDB 조회
        if not active_sessions:
            sessions = self.db_repo.query(
                IndexName='UserIdIndex',
                KeyConditionExpression='user_id = :uid',
                FilterExpression='is_active = :active',
                ExpressionAttributeValues={
                    ':uid': user_id,
                    ':active': True
                }
            )
            active_sessions = sessions
        
        return active_sessions
    
    def update_last_activity(self, session_id: str):
        """마�?�??�동 ?�간 ?�데?�트"""
        try:
            now = datetime.utcnow().isoformat()
            
            # DynamoDB ?�데?�트
            self.db_repo.update_item(
                {'session_id': session_id},
                {'last_activity': now}
            )
            
            # Redis 캐시 ?�데?�트
            cache_key = f"session:{session_id}"
            cached = self.redis_repo.get(cache_key)
            if cached:
                session_data = json.loads(cached) if isinstance(cached, str) else cached
                session_data['last_activity'] = now
                ttl = self.redis_repo.ttl(cache_key)
                if ttl > 0:
                    self.redis_repo.set(cache_key, session_data, ttl=ttl)
                    
        except Exception as e:
            logger.error(f"Failed to update last activity: {e}")
    
    def cleanup_expired_sessions(self) -> int:
        """만료???�션 ?�리 (Lambda�?주기???�행)"""
        current_time = datetime.utcnow()
        cleaned_count = 0
        
        try:
            # 만료???�션 ?�캔
            expired_sessions = self.db_repo.scan(
                FilterExpression='expires_at < :now AND is_active = :true',
                ExpressionAttributeValues={
                    ':now': current_time.isoformat(),
                    ':true': True
                }
            )
            
            for session in expired_sessions:
                self.revoke_session(session['session_id'], "Session expired")
                cleaned_count += 1
            
            # 메트�?발행
            if cleaned_count > 0:
                self.metrics.publish('SessionsCleaned', cleaned_count)
            
            logger.info(f"?�리??만료 ?�션: {cleaned_count}�?)
            
        except Exception as e:
            logger.error(f"?�션 ?�리 ?�패: {e}")
        
        return cleaned_count
    
    def _generate_session_id(self, user_id: str, device_fingerprint: str) -> str:
        """?�션 ID ?�성"""
        data = f"{user_id}_{device_fingerprint}_{datetime.utcnow().isoformat()}_{os.urandom(16).hex()}"
        return hashlib.sha256(data.encode()).hexdigest()
