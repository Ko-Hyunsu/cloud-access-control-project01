"""
커스?� ?�외 ?�래??
"""


class ZeroTrustException(Exception):
    """기본 ?�외 ?�래??""
    pass


class ValidationError(ZeroTrustException):
    """?�력 검�??�류"""
    pass


class AuthorizationError(ZeroTrustException):
    """?�증/?��? ?�류"""
    pass


class ResourceNotFoundError(ZeroTrustException):
    """리소?��? 찾을 ???�음"""
    pass


class RateLimitError(ZeroTrustException):
    """?�청 ?�한 초과"""
    pass


class ConfigurationError(ZeroTrustException):
    """?�정 ?�류"""
    pass


class ExternalServiceError(ZeroTrustException):
    """?��? ?�비???�류"""
    pass


class SecurityGroupError(ZeroTrustException):
    """보안 그룹 관???�류"""
    pass


class SessionError(ZeroTrustException):
    """?�션 관???�류"""
    pass


class TTLError(ZeroTrustException):
    """TTL 관???�류"""
    pass


class RiskCalculationError(ZeroTrustException):
    """?�험 ?�수 계산 ?�류"""
    pass
