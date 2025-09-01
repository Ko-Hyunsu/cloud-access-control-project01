"""
시스템 전역 상수 정의
"""

from src.models.enums import RiskLevel

# 위험 점수 계산 가중치
RISK_WEIGHTS = {
    'time_risk': 0.10,
    'location_risk': 0.45,
    'behavior_risk': 0.45
}

# 위험 레벨별 TTL 매핑 (분 단위)
TTL_MAPPING = {
    RiskLevel.LOW: 240,      # 4시간
    RiskLevel.MEDIUM: 120,   # 2시간
    RiskLevel.HIGH: 60,      # 1시간
    RiskLevel.CRITICAL: 0    # 접근 차단
}

# 위험 레벨별 세션 지속 시간 (시간 단위)
SESSION_DURATIONS = {
    RiskLevel.LOW: 12,      # 12시간
    RiskLevel.MEDIUM: 4,    # 4시간
    RiskLevel.HIGH: 1,      # 1시간
    RiskLevel.CRITICAL: 0   # 세션 생성 불가
}

# 신뢰할 수 있는 IP 대역
TRUSTED_IP_RANGES = [
    '10.0.0.0/8',        # 내부 네트워크
    '172.16.0.0/12',     # 내부 네트워크
    '192.168.0.0/16',    # 내부 네트워크
    # 회사 공인 IP 추가
]

# 국가별 위험도
HIGH_RISK_COUNTRIES = ['CN', 'RU', 'KP', 'IR', 'SY']
MEDIUM_RISK_COUNTRIES = ['IN', 'BR', 'NG', 'PK', 'VN']

# 업무 시간 정의
BUSINESS_HOURS = {
    'weekday': {'start': 9, 'end': 18},
    'weekend': {'start': 10, 'end': 17}
}

# 민감한 리소스 및 위험 점수
SENSITIVE_RESOURCES = {
    'production-db': 80,
    'customer-data': 85,
    'financial-records': 90,
    'admin-panel': 75,
    'config': 70,
    'secret': 85,
    'key': 80,
    'password': 85,
    'token': 80,
    'staging-env': 50,
    'internal-api': 50,
    'analytics-db': 45
}

# 최대 TTL 연장 횟수
MAX_TTL_EXTENSIONS = 3

# 세션 관련 설정
SESSION_CACHE_TTL = 3600  # Redis 캐시 TTL (초)
MAX_SESSIONS_PER_USER = 5  # 사용자당 최대 세션 수

# 행동 분석 설정
BEHAVIOR_HISTORY_SIZE = 1000  # 보관할 행동 기록 수
BEHAVIOR_HISTORY_TTL = 86400 * 90  # 90일

# 디바이스 신뢰 점수 조정값
DEVICE_TRUST_ADJUSTMENTS = {
    'successful_auth': 5,
    'failed_auth': -10,
    'suspicious_activity': -20,
    'normal_activity': 1
}

# 위험한 행동 시퀀스 패턴
DANGEROUS_SEQUENCES = [
    ['login', 'admin', 'delete'],
    ['login', 'export', 'export', 'export'],
    ['login', 'permission', 'grant'],
    ['config', 'modify', 'apply'],
    ['backup', 'download', 'delete']
]

# 정상 행동 시퀀스 패턴
NORMAL_SEQUENCES = [
    ['login', 'dashboard', 'view_data'],
    ['login', 'settings', 'update_profile'],
    ['login', 'reports', 'download'],
    ['login', 'search', 'view']
]

# CloudWatch 메트릭 네임스페이스
METRICS_NAMESPACE = 'ZeroTrust/SecurityGroup'

# SNS 주제 ARN
SNS_ALERT_TOPIC = 'arn:aws:sns:ap-northeast-2:123456789012:security-alerts'

# DynamoDB 테이블 이름
DYNAMODB_TABLES = {
    'rules': 'SecurityGroupTTLRules',
    'sessions': 'UserSessions',
    'audit_logs': 'AuditLogs',
    'device_profiles': 'DeviceProfiles'
}