"""
CloudWatch 메트�?발행
"""

import boto3
import os
from datetime import datetime
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)


class MetricsPublisher:
    """CloudWatch 메트�?발행"""
    
    def __init__(self):
        self.cloudwatch = boto3.client('cloudwatch')
        self.namespace = os.environ.get('CLOUDWATCH_NAMESPACE', 'ZeroTrust/SecurityGroup')
        self.environment = os.environ.get('STAGE', 'dev')
        
    def publish(self, metric_name: str, value: float, unit: str = 'Count', dimensions: Dict = None):
        """?�일 메트�?발행"""
        try:
            metric_data = {
                'MetricName': metric_name,
                'Value': value,
                'Unit': unit,
                'Timestamp': datetime.utcnow()
            }
            
            # 차원 추�?
            if dimensions:
                metric_data['Dimensions'] = [
                    {'Name': k, 'Value': str(v)} for k, v in dimensions.items()
                ]
            else:
                metric_data['Dimensions'] = [
                    {'Name': 'Environment', 'Value': self.environment}
                ]
            
            self.cloudwatch.put_metric_data(
                Namespace=self.namespace,
                MetricData=[metric_data]
            )
            
            logger.debug(f"Metric published: {metric_name}={value}")
            
        except Exception as e:
            logger.error(f"Failed to publish metric {metric_name}: {e}")
    
    def publish_batch(self, metrics: List[Dict[str, Any]]):
        """배치 메트�?발행"""
        try:
            metric_data = []
            timestamp = datetime.utcnow()
            
            for metric in metrics:
                data = {
                    'MetricName': metric['name'],
                    'Value': metric['value'],
                    'Unit': metric.get('unit', 'Count'),
                    'Timestamp': timestamp,
                    'Dimensions': [
                        {'Name': 'Environment', 'Value': self.environment}
                    ]
                }
                
                # 추�? 차원
                if 'dimensions' in metric:
                    for k, v in metric['dimensions'].items():
                        data['Dimensions'].append({'Name': k, 'Value': str(v)})
                
                metric_data.append(data)
            
            # 배치 발행 (최�? 20개씩)
            for i in range(0, len(metric_data), 20):
                batch = metric_data[i:i+20]
                self.cloudwatch.put_metric_data(
                    Namespace=self.namespace,
                    MetricData=batch
                )
            
            logger.debug(f"Batch metrics published: {len(metrics)} metrics")
            
        except Exception as e:
            logger.error(f"Failed to publish batch metrics: {e}")
    
    def publish_access_metrics(self, user_id: str, risk_score: int, result: str):
        """?�근 관??메트�?발행"""
        metrics = [
            {
                'name': 'AccessRequests',
                'value': 1,
                'dimensions': {'Result': result}
            },
            {
                'name': 'RiskScore',
                'value': risk_score,
                'unit': 'None',
                'dimensions': {'User': user_id}
            }
        ]
        
        if result == 'BLOCKED':
            metrics.append({
                'name': 'BlockedAccess',
                'value': 1,
                'dimensions': {'RiskLevel': self._get_risk_level(risk_score)}
            })
        
        self.publish_batch(metrics)
    
    def publish_ttl_metrics(self, action: str, ttl_minutes: int = None):
        """TTL 관??메트�?발행"""
        metrics = []
        
        if action == 'CREATED':
            metrics.append({
                'name': 'RuleCreated',
                'value': 1
            })
            if ttl_minutes:
                metrics.append({
                    'name': 'TTLDuration',
                    'value': ttl_minutes,
                    'unit': 'None'
                })
        
        elif action == 'EXTENDED':
            metrics.append({
                'name': 'TTLExtensions',
                'value': 1
            })
        
        elif action == 'TERMINATED':
            metrics.append({
                'name': 'EarlyTerminations',
                'value': 1
            })
        
        elif action == 'EXPIRED':
            metrics.append({
                'name': 'ExpiredRules',
                'value': 1
            })
        
        if metrics:
            self.publish_batch(metrics)
    
    def publish_session_metrics(self, action: str, risk_level: str = None):
        """?�션 관??메트�?발행"""
        metric_name = {
            'CREATED': 'SessionsCreated',
            'VALIDATED': 'SessionsValidated',
            'REVOKED': 'SessionsRevoked',
            'EXPIRED': 'SessionsExpired'
        }.get(action)
        
        if metric_name:
            dimensions = {'Action': action}
            if risk_level:
                dimensions['RiskLevel'] = risk_level
            
            self.publish(metric_name, 1, dimensions=dimensions)
    
    def _get_risk_level(self, score: int) -> str:
        """?�험 ?�수�??�벨�?변??""
        if score < 30:
            return 'LOW'
        elif score < 60:
            return 'MEDIUM'
        elif score < 80:
            return 'HIGH'
        else:
            return 'CRITICAL'
