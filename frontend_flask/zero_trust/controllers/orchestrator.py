"""
Zero Trust ?�스???��??�트?�이??
"""

import json
import time
import hashlib
from datetime import datetime
from typing import Dict, Any

from controllers.security_group_controller import SecurityGroupTTLController
from controllers.session_controller import SessionManager
from services.risk_calculator import RiskScoreCalculator
from services.behavior_analyzer import UserBehaviorAnalyzer
from services.device_profiler import DeviceProfiler
from services.webauthn_service import WebAuthnService
from models.access_context import AccessContext
from models.enums import RiskLevel, AlertType
from utils.logger import get_logger, log_audit
from utils.metrics import MetricsPublisher
from config.aws_config import get_sns_client
from config.settings import Settings

logger = get_logger(__name__)


class ZeroTrustOrchestrator:
    """Zero Trust ?�스???�합 관�?""
    
    def __init__(self):
        self.sg_controller = SecurityGroupTTLController()
        self.risk_calculator = RiskScoreCalculator()
        self.session_manager = SessionManager()
        self.behavior_analyzer = UserBehaviorAnalyzer()
        self.device_profiler = DeviceProfiler()
        self.webauthn_service = WebAuthnService()
        self.metrics = MetricsPublisher()
        self.sns_client = get_sns_client() if Settings.SNS_ALERT_TOPIC_ARN else None
        
    def process_access_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        ?�근 ?�청 처리 (?�체 ?�로??
        
        Args:
            request: ?�근 ?�청 ?�이??
            
        Returns:
            처리 결과
        """
        try:
            start_time = time.time()
            request_id = self._generate_request_id(request)
            
            logger.info(f"?�근 ?�청 처리 ?�작: {request_id}")
            
            # 1. 컨텍?�트 ?�성
            context = self._create_access_context(request)
            
            # 2. ?�바?�스 ?�로?�일�?(?�성?�된 경우)
            device_trust = 50
            if Settings.ENABLE_DEVICE_FINGERPRINTING:
                device_profile = self.device_profiler.get_or_create_profile(
                    request.get('device_id'),
                    request
                )
                device_trust = device_profile.trust_score
                logger.debug(f"?�바?�스 ?�뢰 ?�수: {device_trust}")
            
            # 3. ?�동 ?�턴 분석 (?�성?�된 경우)
            behavior_analysis = {'anomaly_score': 0, 'anomalies': [], 'confidence': 0}
            if Settings.ENABLE_BEHAVIOR_ANALYSIS:
                current_behavior = {
                    'timestamp': time.time(),
                    'hour': context.access_time.hour,
                    'weekday': context.access_time.weekday(),
                    'resource': context.requested_resource,
                    'location': request.get('location'),
                    'action': request.get('action', 'access'),
                    'ip': context.source_ip,
                    'device_id': context.device_id
                }
                
                behavior_analysis = self.behavior_analyzer.analyze_pattern(
                    context.user_id,
                    current_behavior
                )
                logger.debug(f"?�동 분석 결과: {behavior_analysis}")
            
            # 4. ?�험 ?�수 계산
            risk_score, risk_details = self.risk_calculator.calculate_risk_score(context)
            
            # ?�동 분석 �??�바?�스 ?�뢰??반영
            risk_score = self._adjust_risk_score(
                risk_score,
                behavior_analysis['anomaly_score'],
                device_trust
            )
            
            risk_details['behavior_anomaly'] = behavior_analysis['anomaly_score']
            risk_details['device_trust'] = device_trust
            
            # 5. ?�험 ?�벨 결정
            risk_level = self.risk_calculator.get_risk_level(risk_score)
            
            logger.info(f"?�험 ?��? ?�료: Score={risk_score}, Level={risk_level}")
            
            # 6. 접근 결정
            if risk_level == RiskLevel.CRITICAL:
                # 접근 차단 알림
                self._send_alert(
                    AlertType.HIGH_RISK_ACCESS,
                    context.user_id,
                    {
                        'risk_score': risk_score,
                        'anomalies': behavior_analysis['anomalies'],
                        'source_ip': context.source_ip,
                        'resource': context.requested_resource
                    }
                )
                
                # 감사 로그
                log_audit('ACCESS_DENIED', context.user_id, {
                    'risk_score': risk_score,
                    'risk_level': risk_level.value,
                    'request_id': request_id
                })
                
                # 메트릭 발행
                self.metrics.publish_access_metrics(context.user_id, risk_score, 'BLOCKED')
                
                return {
                    'success': False,
                    'reason': 'High risk detected',
                    'risk_score': risk_score,
                    'risk_level': risk_level.value,
                    'anomalies': behavior_analysis['anomalies'],
                    'required_auth': self.risk_calculator.get_required_auth_methods(risk_score)
                }
            
            # 6-1. 높은 위험도인 경우 QR코드 인증 요구
            if risk_level in [RiskLevel.HIGH, RiskLevel.MEDIUM] and risk_score >= 50:
                logger.info(f"높은 위험도 감지: QR코드 인증 필요 - Score={risk_score}, Level={risk_level}")
                
                # QR코드 생성
                qr_data = self.webauthn_service.generate_auth_qr(
                    user_id=context.user_id,
                    request_id=request_id,
                    risk_level=risk_level.value
                )
                
                return {
                    'success': False,
                    'reason': 'QR code authentication required',
                    'risk_score': risk_score,
                    'risk_level': risk_level.value,
                    'qr_code': qr_data['qr_code'],
                    'auth_token': qr_data['auth_token'],
                    'mobile_url': qr_data['mobile_url'],
                    'expires_in': qr_data['expires_in'],
                    'required_auth': ['biometric'],
                    'request_id': request_id
                }
            
            # 7. TTL 결정
            base_ttl = self.risk_calculator.get_ttl_minutes(risk_score)
            adaptive_ttl = self.risk_calculator.calculate_adaptive_ttl(base_ttl, context)
            
            # 8. 보안 그룹 규칙 추�?
            sg_result = self.sg_controller.add_temporary_rule(
                security_group_id=request['security_group_id'],
                user_id=context.user_id,
                source_ip=context.source_ip,
                port=request['port'],
                ttl_minutes=adaptive_ttl,
                risk_score=risk_score,
                protocol=request.get('protocol', 'tcp')
            )
            
            if not sg_result['success']:
                logger.error(f"보안 그룹 규칙 추�? ?�패: {sg_result}")
                return sg_result
            
            # 9. ?�션 ?�성
            device_fingerprint = self._calculate_device_fingerprint(request)
            session = self.session_manager.create_session(
                user_id=context.user_id,
                risk_level=risk_level,
                ip_address=context.source_ip,
                device_fingerprint=device_fingerprint,
                permissions=request.get('permissions', ['read'])
            )
            
            # 10. 감사 로그
            log_audit('ACCESS_GRANTED', context.user_id, {
                'risk_score': risk_score,
                'risk_level': risk_level.value,
                'ttl_minutes': adaptive_ttl,
                'session_id': session.session_id if session else None,
                'rule_id': sg_result.get('rule_id'),
                'request_id': request_id
            })
            
            # 11. 메트�?발행
            self.metrics.publish_access_metrics(context.user_id, risk_score, 'GRANTED')
            
            elapsed_time = time.time() - start_time
            logger.info(f"?�근 ?�청 처리 ?�료: {request_id}, ?�요 ?�간: {elapsed_time:.3f}�?)
            
            return {
                'success': True,
                'session_id': session.session_id if session else None,
                'risk_score': risk_score,
                'risk_level': risk_level.value,
                'risk_details': risk_details,
                'ttl_minutes': adaptive_ttl,
                'expires_at': session.expires_at.isoformat() if session else None,
                'rule_id': sg_result.get('rule_id'),
                'required_auth': self.risk_calculator.get_required_auth_methods(risk_score),
                'processing_time': elapsed_time
            }
            
        except Exception as e:
            logger.error(f"?�근 ?�청 처리 ?�패: {str(e)}", exc_info=True)
            return {
                'success': False,
                'error': 'Internal server error',
                'message': str(e) if Settings.DEBUG else 'An error occurred processing your request'
            }
    
    def _create_access_context(self, request: Dict) -> AccessContext:
        """?�근 컨텍?�트 ?�성"""
        return AccessContext(
            user_id=request['user_id'],
            source_ip=request['source_ip'],
            access_time=datetime.utcnow(),
            location=request.get('location'),
            device_id=request.get('device_id'),
            user_agent=request.get('user_agent'),
            requested_resource=request.get('resource'),
            authentication_method=request.get('auth_method'),
            vpn_connected=request.get('vpn_connected', False),
            request_id=request.get('request_id')
        )
    
    def _adjust_risk_score(self, base_score: int, behavior_anomaly: float, device_trust: float) -> int:
        """?�험 ?�수 조정"""
        # ?�동 ?�상 반영 (최�? 30% 가중치)
        adjusted = base_score + (behavior_anomaly * 0.3)
        
        # ?�바?�스 ?�뢰??반영 (?�뢰?��? ??��?�록 ?�수 증�?)
        device_adjustment = (100 - device_trust) * 0.1
        adjusted += device_adjustment
        
        # 0-100 범위�??�규??
        return min(100, max(0, int(adjusted)))
    
    def _calculate_device_fingerprint(self, request: Dict) -> str:
        """?�바?�스 지�?계산"""
        device_data = {
            'user_agent': request.get('user_agent', ''),
            'screen_resolution': request.get('screen_resolution', ''),
            'timezone': request.get('timezone', ''),
            'language': request.get('language', ''),
            'platform': request.get('platform', ''),
            'device_id': request.get('device_id', '')
        }
        
        fingerprint_string = json.dumps(device_data, sort_keys=True)
        return hashlib.sha256(fingerprint_string.encode()).hexdigest()
    
    def _generate_request_id(self, request: Dict) -> str:
        """?�청 ID ?�성"""
        if 'request_id' in request:
            return request['request_id']
        
        data = f"{request.get('user_id')}_{time.time()}_{request.get('source_ip')}"
        return hashlib.md5(data.encode()).hexdigest()
    
    def _send_alert(self, alert_type: AlertType, user_id: str, details: Dict):
        """보안 ?�림 발송"""
        if not self.sns_client or not Settings.SNS_ALERT_TOPIC_ARN:
            logger.warning("SNS not configured, skipping alert")
            return
        
        try:
            message = {
                'alert_type': alert_type.value,
                'user_id': user_id,
                'details': details,
                'timestamp': datetime.utcnow().isoformat(),
                'environment': Settings.STAGE
            }
            
            self.sns_client.publish(
                TopicArn=Settings.SNS_ALERT_TOPIC_ARN,
                Message=json.dumps(message),
                Subject=f'[{Settings.STAGE}] Security Alert: {alert_type.value}'
            )
            
            logger.info(f"?�림 발송: {alert_type.value}")
            
        except Exception as e:
            logger.error(f"?�림 발송 ?�패: {str(e)}")
