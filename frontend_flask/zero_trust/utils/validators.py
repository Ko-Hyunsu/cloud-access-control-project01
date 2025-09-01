"""
?�력 검�??�틸리티
"""

import re
from typing import Dict, Any
from ipaddress import ip_address, IPv4Address, IPv6Address
from utils.exceptions import ValidationError


def validate_ip(ip: str) -> bool:
    """IP 주소 검�?""
    try:
        ip_obj = ip_address(ip)
        return True
    except ValueError:
        return False


def validate_port(port: Any) -> bool:
    """?�트 번호 검�?""
    try:
        port_num = int(port)
        return 1 <= port_num <= 65535
    except (ValueError, TypeError):
        return False


def validate_user_id(user_id: str) -> bool:
    """?�용??ID 검�?""
    if not user_id or not isinstance(user_id, str):
        return False
    
    # ?�파�? ?�자, ?�더?�코?? ?�이?�만 ?�용
    pattern = r'^[a-zA-Z0-9_-]{3,50}$'
    return bool(re.match(pattern, user_id))


def validate_security_group_id(sg_id: str) -> bool:
    """보안 그룹 ID 검�?""
    if not sg_id or not isinstance(sg_id, str):
        return False
    
    # AWS 보안 그룹 ID ?�식: sg-xxxxxxxxxxxxxxxxx
    pattern = r'^sg-[a-f0-9]{17}$'
    return bool(re.match(pattern, sg_id))


def validate_ttl(ttl: Any) -> bool:
    """TTL �?검�?""
    try:
        ttl_min = int(ttl)
        # 최소 1�? 최�? 8?�간(480�?
        return 1 <= ttl_min <= 480
    except (ValueError, TypeError):
        return False


def validate_access_request(data: Dict[str, Any]) -> None:
    """?�근 ?�청 ?�이??검�?""
    required_fields = ['source_ip', 'security_group_id', 'port']
    
    # ?�수 ?�드 체크
    for field in required_fields:
        if field not in data:
            raise ValidationError(f"Required field missing: {field}")
    
    # IP 주소 검�?
    if not validate_ip(data['source_ip']):
        raise ValidationError(f"Invalid IP address: {data['source_ip']}")
    
    # 보안 그룹 ID 검�?
    if not validate_security_group_id(data['security_group_id']):
        raise ValidationError(f"Invalid security group ID: {data['security_group_id']}")
    
    # ?�트 검�?
    if not validate_port(data['port']):
        raise ValidationError(f"Invalid port number: {data['port']}")
    
    # ?�택???�드 검�?
    if 'user_id' in data and not validate_user_id(data['user_id']):
        raise ValidationError(f"Invalid user ID: {data['user_id']}")
    
    if 'device_id' in data and not data['device_id']:
        raise ValidationError("Device ID cannot be empty")
    
    if 'requested_resource' in data:
        resource = data['requested_resource']
        if not isinstance(resource, str) or len(resource) > 255:
            raise ValidationError("Invalid resource name")


def validate_ttl_extension(data: Dict[str, Any]) -> None:
    """TTL ?�장 ?�청 검�?""
    required_fields = ['rule_id', 'additional_minutes']
    
    # ?�수 ?�드 체크
    for field in required_fields:
        if field not in data:
            raise ValidationError(f"Required field missing: {field}")
    
    # 규칙 ID 검�?
    if not data['rule_id'] or not isinstance(data['rule_id'], str):
        raise ValidationError("Invalid rule ID")
    
    # 추�? ?�간 검�?
    try:
        minutes = int(data['additional_minutes'])
        if minutes < 1 or minutes > 240:  # 최�? 4?�간 ?�장
            raise ValidationError("Additional minutes must be between 1 and 240")
    except (ValueError, TypeError):
        raise ValidationError("Invalid additional minutes value")


def validate_session_id(session_id: str) -> bool:
    """?�션 ID 검�?""
    if not session_id or not isinstance(session_id, str):
        return False
    
    # 64???�시 ?�식
    pattern = r'^[a-f0-9]{64}$'
    return bool(re.match(pattern, session_id))


def sanitize_input(value: str) -> str:
    """?�력�??�균"""
    if not isinstance(value, str):
        return str(value)
    
    # HTML ?�그 ?�거
    value = re.sub(r'<[^>]+>', '', value)
    
    # ?�수 문자 ?�스케?�프
    value = value.replace('&', '&amp;')
    value = value.replace('<', '&lt;')
    value = value.replace('>', '&gt;')
    value = value.replace('"', '&quot;')
    value = value.replace("'", '&#x27;')
    
    # 공백 ?�리
    value = ' '.join(value.split())
    
    return value[:1000]  # 최�? 길이 ?�한
