"""
Risk Score 계산 �?TTL 매핑 ?�비??
"""

from typing import Dict, List, Tuple, Optional
from ipaddress import ip_address, ip_network
import numpy as np

from models.access_context import AccessContext
from models.enums import RiskLevel
from repositories.redis_repository import RedisRepository
from services.behavior_analyzer import UserBehaviorAnalyzer
from utils.logger import get_logger
from config.constants import (
    RISK_WEIGHTS,
    TTL_MAPPING,
    TRUSTED_IP_RANGES,
    HIGH_RISK_COUNTRIES,
    MEDIUM_RISK_COUNTRIES,
    BUSINESS_HOURS,
    SENSITIVE_RESOURCES
)

logger = get_logger(__name__)


class RiskScoreCalculator:
    """?�험 ?�수 계산 �?TTL 매핑"""
    
    def __init__(self):
        self.redis_repo = RedisRepository()
        self.behavior_analyzer = UserBehaviorAnalyzer()
        self.weights = RISK_WEIGHTS
        self.ttl_mapping = TTL_MAPPING
        
    def calculate_risk_score(self, context: AccessContext) -> Tuple[int, Dict]:
        """
        종합 ?�험 ?�수 계산
        
        Args:
            context: ?�근 컨텍?�트 ?�보
            
        Returns:
            (risk_score, risk_details)
        """
        risk_components = {}
        
        # 1. ?�간 기반 ?�험??
        time_risk = self._calculate_time_risk(context)
        risk_components['time_risk'] = time_risk
        
        # 2. ?�치 기반 ?�험??
        location_risk = self._calculate_location_risk(context)
        risk_components['location_risk'] = location_risk
        
        # 3. ?�동 ?�턴 ?�험??
        behavior_risk = self._calculate_behavior_risk(context)
        risk_components['behavior_risk'] = behavior_risk
        
        # 4. 리소??민감??
        resource_risk = self._calculate_resource_risk(context)
        risk_components['resource_risk'] = resource_risk
        
        # 가�??�균 계산
        total_score = sum(
            risk_components[key] * self.weights[key] 
            for key in self.weights
        )
        
        # 추�? ?�험 ?�소 체크
        if context.vpn_connected:
            total_score += 75  # VPN ?�용 ???��? ?�험??
            risk_components['vpn_risk'] = 75
        
        # ?�바?�스 ?�뢰??반영
        if context.device_id:
            device_trust = self._get_device_trust_score(context.device_id)
            trust_adjustment = (100 - device_trust) * 0.1
            total_score += trust_adjustment
            risk_components['device_trust_adjustment'] = trust_adjustment
        
        # 최종 ?�수 ?�규??(0-100)
        final_score = min(100, max(0, int(total_score)))
        
        logger.info(f"?�험 ?�수 계산 ?�료: User={context.user_id}, Score={final_score}, Details={risk_components}")
        
        return final_score, risk_components
    
    def _calculate_time_risk(self, context: AccessContext) -> float:
        """?�간 기반 ?�험??계산"""
        hour = context.access_time.hour
        weekday = context.access_time.weekday()
        
        # ?�무 ?�간 체크
        if weekday < 5:  # ??�?
            if BUSINESS_HOURS['weekday']['start'] <= hour < BUSINESS_HOURS['weekday']['end']:
                return 0  # ?�상 ?�무 ?�간
            elif hour in range(7, 9) or hour in range(18, 20):
                return 30  # ?�장 ?�무 ?�간
            else:
                return 70  # ?�야/?�벽 ?�간
        else:  # 주말
            if BUSINESS_HOURS['weekend']['start'] <= hour < BUSINESS_HOURS['weekend']['end']:
                return 50  # 주말 주간
            else:
                return 80  # 주말 ?�간
    
    def _calculate_location_risk(self, context: AccessContext) -> float:
        """?�치 기반 ?�험??계산"""
        # IP ?�??체크
        source_ip = ip_address(context.source_ip)
        
        # ?�뢰?????�는 IP ?�??체크
        for trusted_range in TRUSTED_IP_RANGES:
            if source_ip in ip_network(trusted_range):
                logger.debug(f"IP {context.source_ip}???�뢰 ?�트?�크???�함")
                return 0  # ?�뢰 ?�트?�크
        
        # �??�??�험???��?
        if context.location:
            if context.location in HIGH_RISK_COUNTRIES:
                return 90
            elif context.location in MEDIUM_RISK_COUNTRIES:
                return 60
            elif context.location == 'KR':
                return 20  # ?�국
            else:
                return 40  # 기�? �??
        
        # ?�치 ?�보가 ?�는 경우
        return 50
    
    def _calculate_behavior_risk(self, context: AccessContext) -> float:
        """?�용???�동 ?�턴 ?�험??계산"""
        # ?�동 분석기�? ?�한 ?�상 ?��?
        current_behavior = {
            'timestamp': context.access_time.timestamp(),
            'hour': context.access_time.hour,
            'weekday': context.access_time.weekday(),
            'ip': context.source_ip,
            'resource': context.requested_resource,
            'location': context.location
        }
        
        analysis_result = self.behavior_analyzer.analyze_pattern(
            context.user_id,
            current_behavior
        )
        
        return analysis_result['anomaly_score']
    
    def _calculate_resource_risk(self, context: AccessContext) -> float:
        """?�청 리소?�의 민감??계산"""
        if not context.requested_resource:
            return 30
        
        resource_lower = context.requested_resource.lower()
        
        # 민감???�벨�?체크
        for resource, risk_score in SENSITIVE_RESOURCES.items():
            if resource in resource_lower:
                logger.debug(f"민감??리소???�근 감�?: {context.requested_resource}")
                return risk_score
        
        return 20  # ?�반 리소??
    
    def _get_device_trust_score(self, device_id: str) -> float:
        """?�바?�스 ?�뢰 ?�수 조회"""
        trust_key = f"device_trust:{device_id}"
        trust_score = self.redis_repo.get(trust_key)
        
        if trust_score:
            return float(trust_score)
        
        # ?�로???�바?�스??경우 기본 ?�수
        return 50.0
    
    def get_risk_level(self, risk_score: int) -> RiskLevel:
        """?�험 ?�수�??�벨�?변??""
        if risk_score < 30:
            return RiskLevel.LOW
        elif risk_score < 60:
            return RiskLevel.MEDIUM
        elif risk_score < 80:
            return RiskLevel.HIGH
        else:
            return RiskLevel.CRITICAL
    
    def get_ttl_minutes(self, risk_score: int) -> int:
        """?�험 ?�수???�른 TTL 결정"""
        risk_level = self.get_risk_level(risk_score)
        return self.ttl_mapping[risk_level]
    
    def get_required_auth_methods(self, risk_score: int) -> List[str]:
        """?�험 ?�수???�른 ?�요 ?�증 방법"""
        if risk_score < 30:
            return ['password', 'mfa']
        elif risk_score < 60:
            return ['password', 'mfa', 'biometric']
        elif risk_score < 80:
            return ['password', 'mfa', 'biometric', 'manager_approval']
        else:
            return ['blocked']  # ?�근 차단
    
    def calculate_adaptive_ttl(self, base_ttl: int, context: AccessContext) -> int:
        """
        컨텍?�트 기반 ?�응??TTL 계산
        
        Args:
            base_ttl: 기본 TTL (�?
            context: ?�근 컨텍?�트
            
        Returns:
            조정??TTL (�?
        """
        ttl = base_ttl
        
        # 반복 ?�근 ?�턴??경우 TTL 증�?
        access_frequency = self._get_access_frequency(context.user_id)
        if access_frequency > 5:  # 최근 24?�간 ??5???�상 ?�근
            ttl = int(ttl * 1.5)
            logger.debug(f"빈번???�근 ?�턴 감�?, TTL 증�?: {base_ttl} -> {ttl}")
        
        # 민감??리소?�인 경우 TTL 감소
        if context.requested_resource and any(
            sensitive in context.requested_resource.lower() 
            for sensitive in ['admin', 'config', 'secret']
        ):
            ttl = int(ttl * 0.5)
            logger.debug(f"민감??리소???�근, TTL 감소: {base_ttl} -> {ttl}")
        
        # 최소/최�? TTL ?�한
        ttl = max(15, min(480, ttl))  # 최소 15�? 최�? 8?�간
        
        return ttl
    
    def _get_access_frequency(self, user_id: str) -> int:
        """?�용?�의 최근 24?�간 ?�근 빈도 조회"""
        access_key = f"access_frequency:{user_id}"
        frequency = self.redis_repo.get(access_key)
        return int(frequency) if frequency else 0
