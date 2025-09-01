"""
업계별 Zero Trust 위험도 가중치 설정
업계 표준 및 보안 전문가 권장사항 기반
"""

# ===============================
# 기본 가중치 옵션 (합계: 100%)
# ===============================

# 옵션 1: 균형잡힌 보안 접근법 (일반적 권장)
BALANCED_WEIGHTS = {
    'behavior_risk': 0.45,   # 45% - 사용자 행동 패턴 (가장 중요)
    'location_risk': 0.25,   # 25% - 위치/네트워크 기반
    'time_risk': 0.15,       # 15% - 시간 기반
    'keyword_risk': 0.15,    # 15% - 키워드 기반 위험도 (고정)
}

# 옵션 2: 행동 중심 접근법 (고도화된 기업용)
BEHAVIOR_FOCUSED_WEIGHTS = {
    'behavior_risk': 0.55,   # 55% - 행동 패턴이 가장 중요
    'location_risk': 0.20,   # 20% - 위치/IP 기반
    'time_risk': 0.10,       # 10% - 시간 기반
    'keyword_risk': 0.15,    # 15% - 키워드 기반 위험도 (고정)
}

# 옵션 3: 위치 중심 접근법 (높은 보안 환경)
LOCATION_FOCUSED_WEIGHTS = {
    'behavior_risk': 0.35,   # 35% - 행동 패턴 
    'location_risk': 0.35,   # 35% - 위치가 매우 중요 (금융권 등)
    'time_risk': 0.15,       # 15% - 시간 기반
    'keyword_risk': 0.15,    # 15% - 키워드 기반 위험도 (고정)
}

# 옵션 4: 시간 중심 접근법 (24시간 운영 환경)
TIME_AWARE_WEIGHTS = {
    'behavior_risk': 0.40,   # 40% - 행동 패턴
    'location_risk': 0.20,   # 20% - 위치 기반  
    'time_risk': 0.25,       # 25% - 시간이 중요한 환경
    'keyword_risk': 0.15,    # 15% - 키워드 기반 위험도 (고정)
}

# ===============================
# 업계별 맞춤 가중치
# ===============================

INDUSTRY_WEIGHTS = {
    # 금융/은행업 - 위치 보안이 매우 중요
    'financial': {
        'behavior_risk': 0.35,
        'location_risk': 0.40,  # 해외 접근 매우 민감
        'time_risk': 0.10,
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 기술/소프트웨어 - 행동 패턴이 가장 중요
    'technology': {
        'behavior_risk': 0.50,  # 개발자 행동 패턴 중요
        'location_risk': 0.20,  # 원격 근무 고려
        'time_risk': 0.15,
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 제조업 - 시간과 위치 모두 중요
    'manufacturing': {
        'behavior_risk': 0.35,
        'location_risk': 0.30,  # 공장/사무실 구분
        'time_risk': 0.20,      # 교대 근무 패턴
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 헬스케어 - 행동 패턴과 위치 모두 중요
    'healthcare': {
        'behavior_risk': 0.40,  # 의료진 행동 패턴
        'location_risk': 0.30,  # 병원/클리닉 위치 중요
        'time_risk': 0.15,
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 정부/공공기관 - 모든 요소가 중요
    'government': {
        'behavior_risk': 0.30,
        'location_risk': 0.30,
        'time_risk': 0.25,      # 정해진 근무시간 중요
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 교육 - 행동 패턴 중심
    'education': {
        'behavior_risk': 0.45,  # 학생/교직원 행동 패턴
        'location_risk': 0.25,  # 캠퍼스/원격 학습
        'time_risk': 0.15,
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    },
    
    # 유통/서비스업 - 균형잡힌 접근
    'retail': {
        'behavior_risk': 0.40,
        'location_risk': 0.25,  # 매장/본사 구분
        'time_risk': 0.20,      # 영업시간 고려
        'keyword_risk': 0.15,   # 15% - 키워드 기반 위험도 (고정)
    }
}

# ===============================
# 위험도 계산 함수
# ===============================

def calculate_comprehensive_risk_score(
    time_risk: int, 
    location_risk: int, 
    behavior_risk: int, 
    keyword_risk: int = 0,
    weights: dict = None,
    industry: str = None
) -> dict:
    """
    종합적인 위험도 점수 계산
    
    Args:
        time_risk: 시간 기반 위험도 (0-100)
        location_risk: 위치 기반 위험도 (0-100)  
        behavior_risk: 행동 기반 위험도 (0-100)
        weights: 커스텀 가중치 (선택사항)
        industry: 업계 종류 (선택사항)
    
    Returns:
        dict: 위험도 분석 결과
    """
    
    print("=" * 60)
    print("🔍 위험도 계산 과정 상세 로그")
    print("=" * 60)
    
    # 입력값 로그
    print(f"📊 입력 위험도 점수:")
    print(f"   - 시간 위험도: {time_risk}/100")
    print(f"   - 위치 위험도: {location_risk}/100")
    print(f"   - 행동 위험도: {behavior_risk}/100")
    print(f"   - 키워드 위험도: {keyword_risk}/100")
    
    # 가중치 선택
    if weights:
        risk_weights = weights
        print(f"📋 사용 가중치: 커스텀 가중치")
    elif industry and industry in INDUSTRY_WEIGHTS:
        risk_weights = INDUSTRY_WEIGHTS[industry]
        print(f"📋 사용 가중치: {industry} 업계 가중치")
    else:
        risk_weights = BALANCED_WEIGHTS  # 기본값
        print(f"📋 사용 가중치: 기본 균형 가중치")
    
    print(f"📋 가중치 상세:")
    print(f"   - 시간 가중치: {risk_weights['time_risk']:.3f} ({risk_weights['time_risk']*100:.1f}%)")
    print(f"   - 위치 가중치: {risk_weights['location_risk']:.3f} ({risk_weights['location_risk']*100:.1f}%)")
    print(f"   - 행동 가중치: {risk_weights['behavior_risk']:.3f} ({risk_weights['behavior_risk']*100:.1f}%)")
    print(f"   - 키워드 가중치: {risk_weights['keyword_risk']:.3f} ({risk_weights['keyword_risk']*100:.1f}%)")
    
    # 가중 기여도 계산
    time_contribution = time_risk * risk_weights['time_risk']
    location_contribution = location_risk * risk_weights['location_risk']
    behavior_contribution = behavior_risk * risk_weights['behavior_risk']
    keyword_contribution = keyword_risk * risk_weights['keyword_risk']
    
    print(f"🧮 가중 기여도 계산:")
    print(f"   - 시간 기여도: {time_risk} × {risk_weights['time_risk']:.3f} = {time_contribution:.1f}")
    print(f"   - 위치 기여도: {location_risk} × {risk_weights['location_risk']:.3f} = {location_contribution:.1f}")
    print(f"   - 행동 기여도: {behavior_risk} × {risk_weights['behavior_risk']:.3f} = {behavior_contribution:.1f}")
    print(f"   - 키워드 기여도: {keyword_risk} × {risk_weights['keyword_risk']:.3f} = {keyword_contribution:.1f}")
    
    # 4요소 통합 가중 평균 계산 (키워드 포함)
    weighted_score = time_contribution + location_contribution + behavior_contribution + keyword_contribution
    
    print(f"📈 가중 평균 계산:")
    print(f"   - 계산식: {time_contribution:.1f} + {location_contribution:.1f} + {behavior_contribution:.1f} + {keyword_contribution:.1f}")
    print(f"   - 가중 평균: {weighted_score:.1f}")
    
    # 0-100 범위로 정규화
    final_score = min(100, max(0, round(weighted_score)))
    
    print(f"🎯 최종 점수 정규화:")
    print(f"   - 원본 점수: {weighted_score:.1f}")
    print(f"   - 정규화 후: {final_score}/100")
    
    # 위험 레벨 결정 (업계 표준)
    print(f"🚨 위험 레벨 결정:")
    print(f"   - 점수 범위: 0-24 = LOW, 25-49 = MEDIUM, 50-74 = HIGH, 75-100 = CRITICAL")
    
    if final_score < 25:
        risk_level = 'LOW'
        ttl_minutes = 240  # 4시간
        print(f"   - 결정: LOW (TTL: 240분 = 4시간)")
    elif final_score < 50:
        risk_level = 'MEDIUM' 
        ttl_minutes = 120  # 2시간
        print(f"   - 결정: MEDIUM (TTL: 120분 = 2시간)")
    elif final_score < 75:
        risk_level = 'HIGH'
        ttl_minutes = 60   # 1시간
        print(f"   - 결정: HIGH (TTL: 60분 = 1시간)")
    else:
        risk_level = 'CRITICAL'
        ttl_minutes = 15   # 15분
        print(f"   - 결정: CRITICAL (TTL: 15분)")
    
    print(f"✅ 최종 결과: {final_score}/100 → {risk_level} 레벨 (TTL: {ttl_minutes}분)")
    print("=" * 60)
    
    return {
        'final_score': final_score,
        'risk_level': risk_level,
        'ttl_minutes': ttl_minutes,
        'risk_components': {
            'time_risk': time_risk,
            'location_risk': location_risk, 
            'behavior_risk': behavior_risk,
            'keyword_risk': keyword_risk
        },
        'weights_used': risk_weights,
        'weighted_contributions': {
            'time_contribution': round(time_risk * risk_weights['time_risk'], 1),
            'location_contribution': round(location_risk * risk_weights['location_risk'], 1),
            'behavior_contribution': round(behavior_risk * risk_weights['behavior_risk'], 1),
            'keyword_contribution': round(keyword_risk * risk_weights['keyword_risk'], 1)
        }
    }

# ===============================
# 동적 가중치 조정 (고급 기능)
# ===============================

def get_adaptive_weights(context: dict) -> dict:
    """
    컨텍스트에 따른 동적 가중치 조정
    
    Args:
        context: {
            'user_role': 'admin'|'developer'|'user',
            'resource_sensitivity': 'low'|'medium'|'high'|'critical',
            'time_of_day': 'business'|'after_hours'|'weekend',
            'recent_threats': bool
        }
    """
    base_weights = BALANCED_WEIGHTS.copy()
    
    # 관리자는 행동 패턴이 더 중요
    if context.get('user_role') == 'admin':
        base_weights['behavior_risk'] += 0.10
        base_weights['location_risk'] -= 0.05
        base_weights['time_risk'] -= 0.05
    
    # 민감한 리소스는 위치가 더 중요  
    if context.get('resource_sensitivity') in ['high', 'critical']:
        base_weights['location_risk'] += 0.10
        base_weights['behavior_risk'] -= 0.05
        base_weights['time_risk'] -= 0.05
    
    # 업무시간 외에는 시간 위험도 증가
    if context.get('time_of_day') in ['after_hours', 'weekend']:
        base_weights['time_risk'] += 0.10
        base_weights['behavior_risk'] -= 0.05
        base_weights['location_risk'] -= 0.05
    
    # 최근 위협 발생 시 모든 요소 강화 (행동 중심)
    if context.get('recent_threats'):
        base_weights['behavior_risk'] += 0.15
        base_weights['location_risk'] -= 0.05
        base_weights['time_risk'] -= 0.10
    
    # 합계가 1.0이 되도록 정규화
    total = sum(base_weights.values())
    for key in base_weights:
        base_weights[key] = round(base_weights[key] / total, 3)
    
    return base_weights

# ===============================
# 사용 가능한 업계 목록
# ===============================

AVAILABLE_INDUSTRIES = list(INDUSTRY_WEIGHTS.keys())

def get_available_weights() -> dict:
    """사용 가능한 모든 가중치 옵션 반환"""
    return {
        'balanced': BALANCED_WEIGHTS,
        'behavior_focused': BEHAVIOR_FOCUSED_WEIGHTS,
        'location_focused': LOCATION_FOCUSED_WEIGHTS,
        'time_aware': TIME_AWARE_WEIGHTS,
        'industries': INDUSTRY_WEIGHTS
    }
