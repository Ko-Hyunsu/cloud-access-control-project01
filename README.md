# 클라우드 액세스 제어 & Zero Trust 시스템

AWS 기반 클라우드 액세스 제어 시스템과 Zero Trust 보안 모델을 통합한 종합 보안 솔루션입니다. 실시간 위험도 분석, 업계별 맞춤 가중치 시스템, 그리고 동적 TTL 관리를 통해 최신 보안 표준을 구현합니다.

## 🏗️ 프로젝트 구조

### 📁 백엔드 Lambda 함수들
- `auth_challenge_init/` - Cognito 인증 챌린지 초기화
- `approvals_request/` - 새로운 권한 요청 생성 (Zero Trust 위험도 분석 통합)
- `approvals_decide/` - 권한 승인/거부 결정 (EventBridge Scheduler 통합)
- `approvals_get/` - 특정 권한 요청 조회
- `approvals_all/` - 모든 권한 요청 조회 (관리자용)
- `access_toggle/` - IAM 사용자/역할 태그 토글
- `access_revoke/` - 권한 자동 해지
- `early_terminate/` - 조기 세션 종료
- `status_my/` - 사용자별 상태 조회

### 📁 웹 프론트엔드 (Flask)
- `frontend_flask/` - Flask 기반 웹 인터페이스
  - `flask_web.py` - 메인 웹 애플리케이션 (Zero Trust 통합)
  - `templates/` - HTML 템플릿들
    - `zero_trust_sessions.html` - Zero Trust 세션 대시보드
    - `admin.html` - 관리자 대시보드 (위험도 정보 표시)
    - `request.html` - 권한 요청 페이지
    - `status.html` - 상태 확인 페이지
    - `login.html` - Cognito 로그인 페이지
    - `base.html` - 기본 레이아웃 템플릿
  - `zero_trust/` - Zero Trust 모듈
    - `config/` - 설정 및 가중치 관리
      - `aws_config.py` - AWS 설정
      - `constants.py` - 상수 정의
      - `risk_weights.py` - 위험도 가중치 및 업계별 설정
      - `settings.py` - 시스템 설정
      - `weight_settings.json` - 가중치 설정 파일
    - `controllers/` - 핵심 컨트롤러
      - `orchestrator.py` - Zero Trust 오케스트레이터
      - `security_group_controller.py` - 보안 그룹 컨트롤러
      - `session_controller.py` - 세션 컨트롤러
    - `models/` - 데이터 모델
      - `access_context.py` - 접근 컨텍스트
      - `enums.py` - 열거형 정의
      - `session.py` - 세션 모델
    - `repositories/` - 데이터 액세스
      - `dynamodb_repository.py` - DynamoDB 저장소
      - `redis_repository.py` - Redis 저장소
    - `services/` - 핵심 서비스 로직
      - `behavior_analyzer.py` - 행동 분석기
      - `device_profiler.py` - 디바이스 프로파일러
      - `risk_calculator.py` - 위험도 계산기
    - `utils/` - 유틸리티 함수들
      - `exceptions.py` - 예외 처리
      - `logger.py` - 로깅
      - `metrics.py` - 메트릭 수집
      - `validators.py` - 데이터 검증

### 📁 설정 파일들
- `template.yaml` - SAM 템플릿 (Lambda 함수 및 API Gateway 설정)
- `samconfig.toml` - SAM 배포 설정
- `requirements.txt` - Python 의존성 (메인)
- `frontend_flask/requirements.txt` - Flask 프론트엔드 의존성
- `aws_setup_script.py` - AWS 리소스 설정 스크립트

## 🚀 주요 기능

### ✅ 인증 및 권한 관리
- **Cognito PKCE 인증**: 안전한 OAuth 2.0 PKCE 플로우
- **다단계 승인 워크플로우**: 관리자 승인 기반 권한 제어
- **IAM 태그 기반 접근 제어**: 동적 권한 활성화/비활성화
- **자동 권한 해지**: TTL 기반 자동 세션 종료
- **EventBridge Scheduler**: 정확한 시간 기반 권한 해지
- **수동 권한 연장**: 사용자 및 관리자 연장 기능 (위험도별 동적 시간)

### ✅ Zero Trust 보안 모델
- **실시간 위험도 분석**: 4가지 요소 기반 종합 위험도 계산
- **업계별 가중치 시스템**: 7개 업계별 맞춤 보안 설정
- **동적 TTL 관리**: 위험도에 따른 세션 유효시간 조정
- **세션 모니터링**: 실시간 Zero Trust 세션 추적
- **위험도 시각화**: 색상별 위험도 표시 (LOW/MEDIUM/HIGH/CRITICAL)

### ✅ 관리자 기능
- **위험도 정보 표시**: 각 권한 요청의 위험도 점수 및 레벨
- **업계별 가중치 설정**: 웹 인터페이스를 통한 실시간 가중치 조정
- **Zero Trust 세션 대시보드**: 활성/만료/거절된 세션 모니터링
- **실시간 알림**: Slack을 통한 권한 승인/거부 알림
- **권한 연장 관리**: 관리자 권한으로 사용자 권한 연장 가능

## 🎯 Zero Trust 위험도 측정 시스템

### 위험도 구성 요소

#### 1. 시간 위험도 (Time Risk) - 가중치별 조정
```python
# 비즈니스 시간 외 접근 시 위험도 증가
- 비즈니스 시간 (평일 9-18시): 0점
- 비즈니스 시간 외: +20점
- 새벽 시간 (0-6시): +40점
- 주말 접근: +25점
- 평소와 다른 시간대 접근: +15점
```

#### 2. 위치 위험도 (Location Risk) - 가중치별 조정
```python
# IP 기반 위치 분석
- 신뢰할 수 있는 IP (192.168.x.x, 10.x.x.x, 127.x.x.x): 0점
- VPN 사용: +75점
- 위험 국가 (CN, RU, KP, IR, SY): +100점
- 중간 위험 국가 (IN, BR, NG, PK, VN): +30점
- 알 수 없는 IP: +10점
- IP 변경: +10점
- 다른 네트워크 접근: +20점
```

#### 3. 행동 위험도 (Behavior Risk) - 가중치별 조정
```python
# 사용자 행동 패턴 분석
- 접근 빈도 (1시간에 5번 이상): +15점
- 연속 접근 간격 (1분 이내): +20점
- 사용자 에이전트 변경: +10점
- 연속 실패 후 성공: +25점
- 새로운 리소스 접근: +15점
- 평소보다 많은 접근: +10점
```

#### 4. 키워드 위험도 (Keyword Risk) - 고정 15%
```python
# 요청 내용의 고위험 키워드 분석
- 긴급/응급 관련: 50-70점
- 보안사고 관련: 65-70점
- 취약점/패치 관련: 45-70점
- 고위험 시스템 접근: 60-70점
- 권한 에스컬레이션: 55-65점
```

### 위험도 계산 공식

```python
# 업계별 가중치 적용
final_score = (
    time_risk * weights['time_risk'] +
    location_risk * weights['location_risk'] + 
    behavior_risk * weights['behavior_risk'] +
    keyword_risk * 0.15  # 고정 15%
)

# 로컬 접근 시 정규화
if source_ip in ['127.0.0.1', 'localhost', '::1']:
    final_score = max(0, final_score - 20)
```

### 위험 레벨 분류

```python
if final_score < 30:
    risk_level = 'LOW'
elif final_score < 60:
    risk_level = 'MEDIUM'  
elif final_score < 80:
    risk_level = 'HIGH'
else:
    risk_level = 'CRITICAL'
```

### TTL (Time To Live) 매핑

```python
TTL_MAPPING = {
    'LOW': 240,      # 4시간
    'MEDIUM': 120,   # 2시간  
    'HIGH': 60,      # 1시간
    'CRITICAL': 15   # 15분
}
```

## 🏭 업계별 가중치 시스템

### 지원 업계
- **Financial**: 금융업 (위치 보안 중시, 40%)
- **Technology**: 기술업 (행동 패턴 중시, 50%)
- **Manufacturing**: 제조업 (균형잡힌 접근, 35/30/20)
- **Healthcare**: 의료업 (행동/위치 중시, 40/30)
- **Government**: 정부기관 (균형잡힌 접근, 30/30/25)
- **Education**: 교육기관 (행동 패턴 중시, 45%)
- **Retail**: 소매업 (균형잡힌 접근, 40/25/20)

### 가중치 예시
```python
FINANCIAL_WEIGHTS = {
    'time_risk': 0.10,
    'location_risk': 0.40,  # 위치 보안 매우 중요
    'behavior_risk': 0.35,
    'keyword_risk': 0.15    # 고정
}

TECHNOLOGY_WEIGHTS = {
    'time_risk': 0.15,
    'location_risk': 0.20,  # 원격 근무 고려
    'behavior_risk': 0.50,  # 개발자 행동 패턴 중요
    'keyword_risk': 0.15    # 고정
}
```

## 🔧 배포 방법

### 1. 환경 설정
```bash
# Python 3.12 사용 (호환성 고려)
python --version  # 3.12.x 확인

# 가상환경 생성
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
```

### 2. 의존성 설치
```bash
# 메인 의존성
pip install -r requirements.txt

# Flask 프론트엔드 의존성
cd frontend_flask
pip install -r requirements.txt
cd ..
```

### 3. AWS 리소스 설정
```bash
python aws_setup_script.py
```

### 4. 백엔드 배포
```bash
sam build
sam deploy
```

### 5. 프론트엔드 실행
```bash
cd frontend_flask
python flask_web.py
# http://localhost:5002 접속
```

## 🔐 보안 기능

### 인증 및 권한
- **Cognito PKCE**: 안전한 OAuth 2.0 인증
- **JWT 토큰 검증**: 서명 및 만료 검증
- **IAM 태그 기반 제어**: 세밀한 권한 관리
- **자동 세션 해지**: TTL 기반 보안 강화
- **EventBridge Scheduler**: 정확한 시간 기반 권한 해지

### 모니터링 및 알림
- **Slack 알림**: 권한 승인/거부 실시간 알림
- **이메일 알림**: 높은 위험도 접근 시 관리자 알림
- **세션 추적**: DynamoDB 기반 세션 모니터링
- **위험도 대시보드**: 실시간 위험도 시각화
- **Zero Trust 세션 관리**: 활성/만료/거절 세션 추적

## 🧪 테스트

### 테스트 모드
```python
# 테스트용 특별 리소스
test_mapping = {
    'test-low': 'test-low',    # LOW 위험도
    'test-mid': 'test-mid',    # MEDIUM 위험도
    'test-high': 'test-high',  # HIGH 위험도
    'test-crit': 'test-crit'   # CRITICAL 위험도
}
```

### 로컬 개발
```bash
# 프론트엔드 실행
cd frontend_flask
python flask_web.py

# 접속
http://localhost:5002
```

## 📊 시스템 아키텍처

```
사용자 → Flask 웹앱 → Cognito 인증 → Zero Trust 분석 → Lambda API → DynamoDB
                ↓
            위험도 계산 → TTL 결정 → 권한 요청 → 관리자 승인 → IAM 태그 활성화
                ↓
            EventBridge Scheduler → 자동 권한 해지
```

## 🔧 환경 변수

### 필수 환경 변수
```bash
COG_DOMAIN=https://your-cognito-domain.auth.region.amazoncognito.com
COG_CLIENT_ID=your-client-id
COG_CLIENT_SECRET=your-client-secret
COG_REGION=ap-northeast-2
COG_POOL_ID=your-user-pool-id
REDIRECT_URI=http://localhost:5002/callback
API_BASE_URL=https://your-api-gateway-url.amazonaws.com/Prod
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/your-webhook
```

### Lambda 환경 변수 (template.yaml)
```yaml
Environment:
  Variables:
    TOGGLE_FN: AccessToggle
    REVOKE_FN: AccessRevoke
    SCHEDULER_ROLE_ARN: !GetAtt AccessSchedulerInvokeRole.Arn
    GRANTS_TABLE: !Ref AccessGrantsTable
    SCHEDULE_GROUP_NAME: default
    SLACK_WEBHOOK_URL: https://hooks.slack.com/services/your-webhook
    AWS_ACCOUNT_ID: "your-account-id"
    DEFAULT_PRINCIPAL_TYPE: "user"
```

## 🐛 최근 수정사항

### 1. Zero Trust 시스템 통합
- 4가지 위험도 요소 통합 (시간, 위치, 행동, 키워드)
- 업계별 가중치 시스템 구현
- 동적 TTL 관리 시스템

### 2. Flask 웹 인터페이스 개선
- Zero Trust 세션 대시보드 추가
- 위험도 시각화 개선
- 관리자 기능 강화

### 3. 위험도 계산 시스템
- 고위험 키워드 분석 (50-70점)
- 실시간 행동 패턴 분석
- 업계별 맞춤 보안 설정

### 4. EventBridge Scheduler 통합
- 정확한 시간 기반 권한 해지
- 스케줄러 권한 검증
- 에러 처리 개선

## 📝 라이선스

이 프로젝트는 MIT 라이선스 하에 배포됩니다.

## 🤝 기여

버그 리포트나 기능 요청은 GitHub Issues를 통해 제출해주세요.

## 🔗 관련 링크

- [AWS SAM Documentation](https://docs.aws.amazon.com/serverless-application-model/)
- [AWS Cognito Documentation](https://docs.aws.amazon.com/cognito/)
- [Zero Trust Security Model](https://www.nist.gov/cyberframework/zero-trust-architecture)
