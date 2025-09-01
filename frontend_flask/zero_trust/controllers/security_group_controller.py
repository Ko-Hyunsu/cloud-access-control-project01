"""
EC2 보안그룹 ?�바?�드 규칙 TTL ?�어 컨트롤러
"""

import hashlib
import logging
from datetime import datetime, timedelta
from typing import Dict

from repositories.dynamodb_repository import DynamoDBRepository
from utils.logger import get_logger
from utils.metrics import MetricsPublisher
from config.aws_config import get_ec2_client

logger = get_logger(__name__)


class SecurityGroupTTLController:
    """EC2 보안그룹 ?�바?�드 규칙??TTL???�용?�여 ?�간 기반 ?�근 ?�어"""
    
    def __init__(self):
        self.ec2 = get_ec2_client()
        self.db_repo = DynamoDBRepository('SecurityGroupTTLRules')
        self.metrics = MetricsPublisher()
        
    def add_temporary_rule(self, 
                          security_group_id: str,
                          user_id: str,
                          source_ip: str,
                          port: int,
                          ttl_minutes: int,
                          risk_score: int,
                          protocol: str = 'tcp') -> Dict:
        """
        ?�시 ?�바?�드 규칙 추�? (TTL ?�용)
        
        Args:
            security_group_id: ?�??보안 그룹 ID
            user_id: ?�청 ?�용??ID
            source_ip: ?�근 ?�용???�스 IP
            port: ?�용???�트
            ttl_minutes: 규칙 ?�효 ?�간(�?
            risk_score: 계산???�험 ?�수
            protocol: ?�로?�콜 (기본�? tcp)
        """
        try:
            # 규칙 ID ?�성
            rule_id = self._generate_rule_id(security_group_id, source_ip, port)
            
            # CIDR 블록 ?�식?�로 변??
            cidr_ip = f"{source_ip}/32" if '/' not in source_ip else source_ip
            
            # 보안 그룹???�바?�드 규칙 추�?
            response = self.ec2.authorize_security_group_ingress(
                GroupId=security_group_id,
                IpPermissions=[{
                    'IpProtocol': protocol,
                    'FromPort': port,
                    'ToPort': port,
                    'IpRanges': [{
                        'CidrIp': cidr_ip,
                        'Description': f'TTL Rule: User={user_id}, Risk={risk_score}, Expires={ttl_minutes}min'
                    }]
                }]
            )
            
            # TTL ?�보 DynamoDB???�??
            expiration_time = datetime.utcnow() + timedelta(minutes=ttl_minutes)
            rule_data = {
                'rule_id': rule_id,
                'expiration_time': int(expiration_time.timestamp()),
                'security_group_id': security_group_id,
                'user_id': user_id,
                'source_ip': cidr_ip,
                'port': port,
                'protocol': protocol,
                'risk_score': risk_score,
                'created_at': int(datetime.utcnow().timestamp()),
                'ttl_minutes': ttl_minutes,
                'status': 'ACTIVE',
                'extension_count': 0
            }
            
            self.db_repo.put_item(rule_data)
            
            # CloudWatch 메트�?발행
            self.metrics.publish('RuleCreated', 1)
            self.metrics.publish('RiskScore', risk_score)
            
            logger.info(f"규칙 추�? ?�공: {rule_id}, TTL: {ttl_minutes}�?)
            return {
                'success': True,
                'rule_id': rule_id,
                'expiration_time': expiration_time.isoformat(),
                'message': f'규칙??{ttl_minutes}�??�안 ?�성?�됩?�다.'
            }
            
        except Exception as e:
            logger.error(f"규칙 추�? ?�패: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    def extend_rule_ttl(self, rule_id: str, additional_minutes: int, user_id: str) -> Dict:
        """
        기존 규칙??TTL ?�장
        
        Args:
            rule_id: 규칙 ID
            additional_minutes: 추�????�간(�?
            user_id: ?�청 ?�용??ID
        """
        try:
            # 기존 규칙 조회
            rule = self.db_repo.get_item({'rule_id': rule_id})
            
            if not rule:
                return {'success': False, 'error': '규칙??찾을 ???�습?�다.'}
            
            # ?�장 ?�수 체크 (최�? 3??
            if rule.get('extension_count', 0) >= 3:
                return {
                    'success': False, 
                    'error': '최�? ?�장 ?�수�?초과?�습?�다. 관리자 ?�인???�요?�니??'
                }
            
            # ?�로??만료 ?�간 계산
            current_expiration = datetime.fromtimestamp(rule['expiration_time'])
            new_expiration = current_expiration + timedelta(minutes=additional_minutes)
            
            # DynamoDB ?�데?�트
            update_data = {
                'expiration_time': int(new_expiration.timestamp()),
                'extension_count': rule.get('extension_count', 0) + 1,
                'last_extended_by': user_id,
                'last_extended_at': int(datetime.utcnow().timestamp())
            }
            
            self.db_repo.update_item({'rule_id': rule_id}, update_data)
            
            # 메트�?발행
            self.metrics.publish('TTLExtended', 1)
            
            logger.info(f"규칙 ?�장 ?�공: {rule_id}, 추�? {additional_minutes}�?)
            return {
                'success': True,
                'new_expiration': new_expiration.isoformat(),
                'extension_count': update_data['extension_count']
            }
            
        except Exception as e:
            logger.error(f"규칙 ?�장 ?�패: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    def terminate_rule_early(self, rule_id: str, user_id: str) -> Dict:
        """
        규칙 조기 종료 (?�용?��? ?�업 ?�료 ??
        
        Args:
            rule_id: 규칙 ID
            user_id: ?�청 ?�용??ID
        """
        try:
            # 규칙 ?�보 조회
            rule = self.db_repo.get_item({'rule_id': rule_id})
            
            if not rule:
                return {'success': False, 'error': '규칙??찾을 ???�습?�다.'}
            
            # 보안 그룹?�서 규칙 ?�거
            self.ec2.revoke_security_group_ingress(
                GroupId=rule['security_group_id'],
                IpPermissions=[{
                    'IpProtocol': rule['protocol'],
                    'FromPort': rule['port'],
                    'ToPort': rule['port'],
                    'IpRanges': [{'CidrIp': rule['source_ip']}]
                }]
            )
            
            # DynamoDB ?�태 ?�데?�트
            update_data = {
                'status': 'TERMINATED_EARLY',
                'terminated_by': user_id,
                'terminated_at': int(datetime.utcnow().timestamp())
            }
            
            self.db_repo.update_item({'rule_id': rule_id}, update_data)
            
            # ?�용 ?�간 계산 (감사 로그??
            usage_minutes = (datetime.utcnow().timestamp() - rule['created_at']) / 60
            
            # 메트�?발행
            self.metrics.publish('EarlyTermination', 1)
            self.metrics.publish('UsageMinutes', usage_minutes)
            
            logger.info(f"규칙 조기 종료: {rule_id}, ?�용 ?�간: {usage_minutes:.1f}�?)
            return {
                'success': True,
                'usage_minutes': usage_minutes,
                'message': '권한???�공?�으�??�수?�었?�니??'
            }
            
        except Exception as e:
            logger.error(f"규칙 조기 종료 ?�패: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    def cleanup_expired_rules(self):
        """만료??규칙 ?�동 ?�리 (Lambda ?�수�?주기???�행)"""
        current_time = int(datetime.utcnow().timestamp())
        
        # 만료??규칙 조회
        expired_rules = self.db_repo.query_expired_rules(current_time)
        
        cleaned_count = 0
        for rule in expired_rules:
            try:
                # 보안 그룹?�서 규칙 ?�거
                self.ec2.revoke_security_group_ingress(
                    GroupId=rule['security_group_id'],
                    IpPermissions=[{
                        'IpProtocol': rule['protocol'],
                        'FromPort': rule['port'],
                        'ToPort': rule['port'],
                        'IpRanges': [{'CidrIp': rule['source_ip']}]
                    }]
                )
                
                # ?�태 ?�데?�트
                self.db_repo.update_item(
                    {'rule_id': rule['rule_id']},
                    {'status': 'EXPIRED'}
                )
                
                cleaned_count += 1
                logger.info(f"만료 규칙 ?�리: {rule['rule_id']}")
                
            except Exception as e:
                logger.error(f"규칙 ?�리 ?�패: {rule['rule_id']}, {str(e)}")
        
        # 메트�?발행
        self.metrics.publish('ExpiredRulesCleaned', cleaned_count)
        
        return cleaned_count
    
    def _generate_rule_id(self, sg_id: str, ip: str, port: int) -> str:
        """규칙 ID ?�성"""
        data = f"{sg_id}_{ip}_{port}_{datetime.utcnow().isoformat()}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]
