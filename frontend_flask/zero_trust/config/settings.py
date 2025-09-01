"""
설정 파일
"""
import os
from typing import Optional

class Settings:
    """애플리케이션 설정"""
    
    # 기본 설정
    FLASK_ENV = os.environ.get('FLASK_ENV', 'development')
    FLASK_APP = os.environ.get('FLASK_APP', 'flask_web.py')
    
    # 도메인 설정
    BASE_URL = os.environ.get('BASE_URL', 'http://localhost:5002')
    WEBAUTHN_RP_ID = os.environ.get('WEBAUTHN_RP_ID', 'localhost')
    WEBAUTHN_RP_NAME = os.environ.get('WEBAUTHN_RP_NAME', 'Cloud Access Control')
    
    # AWS 설정
    AWS_REGION = os.environ.get('AWS_REGION', 'ap-northeast-2')
    AWS_ACCOUNT_ID = os.environ.get('AWS_ACCOUNT_ID', 'your-aws-account-id')
    
    # Redis 설정
    REDIS_HOST = os.environ.get('REDIS_HOST', 'localhost')
    REDIS_PORT = int(os.environ.get('REDIS_PORT', 6379))
    REDIS_PASSWORD = os.environ.get('REDIS_PASSWORD')
    REDIS_DB = int(os.environ.get('REDIS_DB', 0))
    
    # DynamoDB 설정
    DYNAMODB_ENDPOINT = os.environ.get('DYNAMODB_ENDPOINT', 'https://dynamodb.ap-northeast-2.amazonaws.com')
    
    # 보안 설정
    JWT_SECRET = os.environ.get('JWT_SECRET', 'your-super-secret-jwt-key-change-in-production')
    JWT_ALGORITHM = os.environ.get('JWT_ALGORITHM', 'HS256')
    JWT_EXPIRATION = int(os.environ.get('JWT_EXPIRATION', 3600))
    ENCRYPTION_KEY = os.environ.get('ENCRYPTION_KEY', 'your-encryption-key')
    
    # Cognito 설정
    COG_DOMAIN = os.environ.get('COG_DOMAIN', 'https://your-cognito-domain.auth.ap-northeast-2.amazoncognito.com')
    COG_CLIENT_ID = os.environ.get('COG_CLIENT_ID', 'your-cognito-client-id')
    COG_CLIENT_SECRET = os.environ.get('COG_CLIENT_SECRET', 'your-cognito-client-secret')
    COG_REGION = os.environ.get('COG_REGION', 'ap-northeast-2')
    COG_POOL_ID = os.environ.get('COG_POOL_ID', 'ap-northeast-2_your-pool-id')
    REDIRECT_URI = os.environ.get('REDIRECT_URI', 'http://localhost:5002/callback')
    LOGOUT_URI = os.environ.get('LOGOUT_URI', 'http://localhost:5002/logout')
    
    # 기능 설정
    ENABLE_BEHAVIOR_ANALYSIS = os.environ.get('ENABLE_BEHAVIOR_ANALYSIS', 'true').lower() == 'true'
    ENABLE_DEVICE_FINGERPRINTING = os.environ.get('ENABLE_DEVICE_FINGERPRINTING', 'true').lower() == 'true'
    ENABLE_GEO_BLOCKING = os.environ.get('ENABLE_GEO_BLOCKING', 'true').lower() == 'true'
    ENABLE_AUTO_CLEANUP = os.environ.get('ENABLE_AUTO_CLEANUP', 'true').lower() == 'true'
    
    # 로깅 설정
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    LOG_FORMAT = os.environ.get('LOG_FORMAT', 'text')
    
    # 알림 설정
    ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', 'admin@localhost')
    SLACK_WEBHOOK_URL = os.environ.get('SLACK_WEBHOOK_URL', '')
    SNS_ALERT_TOPIC_ARN = os.environ.get('SNS_ALERT_TOPIC_ARN', '')
