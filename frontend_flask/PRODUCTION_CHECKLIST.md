# 🚀 프로덕션 배포 체크리스트

## ✅ **사전 준비 완료 항목**

### **1. 코드 및 설정 파일**
- [x] Flask 애플리케이션 (`flask_web.py`)
- [x] WebAuthn 지문인식 서비스 (`webauthn_service.py`)
- [x] 모바일 인증 컨트롤러 (`mobile_auth_controller.py`)
- [x] DynamoDB Repository (`dynamodb_repository.py`)
- [x] Redis Repository (`redis_repository.py`)
- [x] 설정 파일 (`settings.py`)
- [x] 모바일 인증 템플릿 (`mobile_auth.html`)
- [x] 요청 페이지 템플릿 (`request.html`)

### **2. 프로덕션 배포 파일**
- [x] Gunicorn 설정 (`gunicorn.conf.py`)
- [x] systemd 서비스 파일 (`cloud-access-control.service`)
- [x] Nginx 설정 (`nginx.conf`)
- [x] 배포 스크립트 (`deploy.sh`)
- [x] SSL 갱신 스크립트 (`ssl-renew.sh`)
- [x] 환경 변수 예시 (`env.example`)
- [x] 배포 가이드 (`DEPLOYMENT.md`)

### **3. 의존성**
- [x] requirements.txt 업데이트 (gunicorn, fido2, qrcode 등 포함)
- [x] Python 3.12 호환성 확인

## 🔧 **프로덕션 배포 시 필요한 작업**

### **1. 서버 환경 설정**
- [ ] Ubuntu 20.04 LTS 이상 서버 준비
- [ ] Python 3.8+ 설치
- [ ] Nginx 설치 및 설정
- [ ] Redis 설치 및 설정
- [ ] 방화벽 설정 (UFW)

### **2. 도메인 및 SSL**
- [ ] 도메인 소유권 확인
- [ ] DNS A 레코드 설정
- [ ] Let's Encrypt SSL 인증서 발급
- [ ] SSL 자동 갱신 설정

### **3. 환경 변수 설정**
- [ ] `env.example`을 `.env`로 복사
- [ ] 실제 값으로 수정:
  - `BASE_URL`: 실제 도메인
  - `WEBAUTHN_RP_ID`: 실제 도메인
  - AWS 자격 증명
  - Redis 비밀번호
  - JWT 시크릿 키

### **4. 배포 실행**
- [ ] 프로젝트를 `/var/www/cloud-access-control`에 업로드
- [ ] `deploy.sh` 스크립트 실행 권한 설정
- [ ] `sudo ./deploy.sh deploy` 실행

## 🧪 **테스트 완료 항목**

### **1. 개발 환경 테스트**
- [x] Flask 개발 서버 실행 성공
- [x] import 경로 문제 해결
- [x] 인코딩 문제 해결
- [x] Redis 연결 실패 시 graceful fallback
- [x] DynamoDB 연결 확인

### **2. 기능 테스트**
- [x] 기본 웹 인터페이스 접근
- [x] 세션 관리 시스템
- [x] 권한 요청 시스템
- [x] WebAuthn 서비스 초기화

## 🚨 **주의사항**

### **1. 보안**
- [ ] 프로덕션에서 JWT_SECRET 변경
- [ ] 환경 변수 파일 권한 설정 (600)
- [ ] HTTPS 강제 리다이렉트 확인
- [ ] 보안 헤더 설정 확인

### **2. 성능**
- [ ] Gunicorn 워커 수 조정 (CPU 코어 수 기반)
- [ ] Nginx 버퍼 크기 최적화
- [ ] Redis 연결 풀 설정
- [ ] 로그 로테이션 설정

### **3. 모니터링**
- [ ] 로그 파일 위치 확인
- [ ] 서비스 상태 모니터링
- [ ] SSL 인증서 만료 알림
- [ ] 백업 스케줄 설정

## 📋 **배포 명령어**

```bash
# 1. 서버에 프로젝트 업로드
cd /var/www/cloud-access-control

# 2. 환경 변수 설정
cp frontend_flask/env.example frontend_flask/.env
nano frontend_flask/.env

# 3. 배포 스크립트 실행
chmod +x frontend_flask/deploy.sh
sudo ./frontend_flask/deploy.sh deploy

# 4. 서비스 상태 확인
sudo ./frontend_flask/deploy.sh status

# 5. SSL 인증서 발급
sudo certbot --nginx -d your-domain.com

# 6. 자동 갱신 설정
sudo crontab -e
# 추가: 0 12 * * * /var/www/cloud-access-control/frontend_flask/ssl-renew.sh
```

## 🎯 **최종 확인**

배포 완료 후 다음 항목들을 확인하세요:

- [ ] 웹사이트가 HTTPS로 접근 가능
- [ ] 지문인식 기능이 정상 작동
- [ ] QR코드 생성이 정상 작동
- [ ] 모바일 인증 페이지 접근 가능
- [ ] 로그 파일이 정상 생성
- [ ] 서비스 자동 시작 설정 완료

---

**🎉 축하합니다! 프로덕션 배포 준비가 완료되었습니다!**
