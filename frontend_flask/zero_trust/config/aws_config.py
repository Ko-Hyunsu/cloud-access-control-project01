"""
AWS ?�라?�언???�정
"""

import boto3
import os
from botocore.config import Config
from utils.logger import get_logger

logger = get_logger(__name__)


# AWS ?�정
AWS_REGION = os.environ.get('AWS_REGION', 'ap-northeast-2')
AWS_ENDPOINT_URL = os.environ.get('AWS_ENDPOINT_URL')  # LocalStack??

# Boto3 ?�정
boto_config = Config(
    region_name=AWS_REGION,
    signature_version='v4',
    retries={
        'max_attempts': 3,
        'mode': 'adaptive'
    }
)


def get_ec2_client():
    """EC2 ?�라?�언???�성"""
    return boto3.client(
        'ec2',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_dynamodb_resource():
    """DynamoDB 리소???�성"""
    kwargs = {'config': boto_config}
    
    # 로컬 개발???�드?�인??
    if os.environ.get('DYNAMODB_ENDPOINT'):
        kwargs['endpoint_url'] = os.environ.get('DYNAMODB_ENDPOINT')
    
    return boto3.resource('dynamodb', **kwargs)


def get_dynamodb_client():
    """DynamoDB ?�라?�언???�성"""
    kwargs = {'config': boto_config}
    
    if os.environ.get('DYNAMODB_ENDPOINT'):
        kwargs['endpoint_url'] = os.environ.get('DYNAMODB_ENDPOINT')
    
    return boto3.client('dynamodb', **kwargs)


def get_sns_client():
    """SNS ?�라?�언???�성"""
    return boto3.client(
        'sns',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_cloudwatch_client():
    """CloudWatch ?�라?�언???�성"""
    return boto3.client(
        'cloudwatch',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_secretsmanager_client():
    """Secrets Manager ?�라?�언???�성"""
    return boto3.client(
        'secretsmanager',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_logs_client():
    """CloudWatch Logs ?�라?�언???�성"""
    return boto3.client(
        'logs',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_iam_client():
    """IAM ?�라?�언???�성"""
    return boto3.client(
        'iam',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_s3_client():
    """S3 ?�라?�언???�성"""
    return boto3.client(
        's3',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )


def get_lambda_client():
    """Lambda ?�라?�언???�성"""
    return boto3.client(
        'lambda',
        config=boto_config,
        endpoint_url=AWS_ENDPOINT_URL
    )
