"""
Enum ?�의
"""

from enum import Enum


class RiskLevel(Enum):
    """?�험 ?�벨"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SessionStatus(Enum):
    """?�션 ?�태"""
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    SUSPENDED = "SUSPENDED"


class RuleStatus(Enum):
    """규칙 ?�태"""
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    TERMINATED_EARLY = "TERMINATED_EARLY"
    EXTENDED = "EXTENDED"


class AuthMethod(Enum):
    """?�증 방법"""
    PASSWORD = "PASSWORD"
    MFA = "MFA"
    BIOMETRIC = "BIOMETRIC"
    MANAGER_APPROVAL = "MANAGER_APPROVAL"
    BLOCKED = "BLOCKED"


class AccessAction(Enum):
    """?�근 ?�션"""
    LOGIN = "LOGIN"
    VIEW = "VIEW"
    EDIT = "EDIT"
    DELETE = "DELETE"
    EXPORT = "EXPORT"
    ADMIN = "ADMIN"
    CONFIG = "CONFIG"


class AlertType(Enum):
    """?�림 ?�형"""
    HIGH_RISK_ACCESS = "HIGH_RISK_ACCESS"
    SUSPICIOUS_BEHAVIOR = "SUSPICIOUS_BEHAVIOR"
    MULTIPLE_FAILURES = "MULTIPLE_FAILURES"
    RULE_EXPIRED = "RULE_EXPIRED"
    SESSION_REVOKED = "SESSION_REVOKED"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
