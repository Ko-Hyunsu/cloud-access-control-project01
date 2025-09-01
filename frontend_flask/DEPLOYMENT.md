# 🚀 Cloud Access Control 프로덕션 배포 가이드

## 📋 **사전 요구사항**

### **1. 서버 환경**
- Ubuntu 20.04 LTS 이상
- Python 3.8 이상
- Nginx
- Redis
- SSL 인증서 (Let's Encrypt)

### **2. 도메인 설정**
- 도메인 소유권 확인
- DNS A 레코드 설정 (서버 IP로)

## 🛠️ **설치 및 설정**

### **1. 시스템 패키지 설치**
```bash
# 시스템 업데이트
sudo apt update && sudo apt upgrade -y

# 필수 패키지 설치
sudo apt install -y python3 python3-pip python3-venv nginx redis-server certbot python3-certbot-nginx

# 방화벽 설정
sudo ufw allow 22
sudo ufw allow 80
sudo ufw allow 443
sudo ufw enable
```

### **2. 프로젝트 배포**
```bash
# 프로젝트 디렉토리 생성
sudo mkdir -p /var/www/cloud-access-control
sudo chown $USER:$USER /var/www/cloud-access-control

# 프로젝트 복사
cd /var/www/cloud-access-control
git clone <your-repository-url> .

# 가상환경 생성
python3 -m venv venv
source venv/bin/activate

# 의존성 설치
pip install -r frontend_flask/requirements.txt
```

### **3. 환경 변수 설정**
```bash
# 환경 변수 파일 복사
cp frontend_flask/env.production frontend_flask/.env

# 환경 변수 편집
nano frontend_flask/.env

# 주요 설정 항목:
# - BASE_URL: https://your-domain.com
# - WEBAUTHN_RP_ID: your-domain.com
# - AWS 설정
# - Redis 설정
# - 보안 키들
```

### **4. SSL 인증서 발급**
```bash
# Let's Encrypt로 SSL 인증서 발급
sudo certbot --nginx -d your-domain.com -d www.your-domain.com

# 자동 갱신 설정
sudo crontab -e
# 추가: 0 12 * * * /var/www/cloud-access-control/frontend_flask/ssl-renew.sh
```

### **5. Nginx 설정**
```bash
# Nginx 설정 파일 복사
sudo cp frontend_flask/nginx.conf /etc/nginx/sites-available/cloud-access-control

# 도메인 수정
sudo nano /etc/nginx/sites-available/cloud-access-control
# your-domain.com을 실제 도메인으로 변경

# 사이트 활성화
sudo ln -s /etc/nginx/sites-available/cloud-access-control /etc/nginx/sites-enabled/
sudo rm /etc/nginx/sites-enabled/default

# Nginx 설정 테스트
sudo nginx -t

# Nginx 재시작
sudo systemctl restart nginx
```

### **6. Gunicorn 서비스 설정**
```bash
# 서비스 파일 복사
sudo cp frontend_flask/cloud-access-control.service /etc/systemd/system/

# 서비스 활성화
sudo systemctl daemon-reload
sudo systemctl enable cloud-access-control
sudo systemctl start cloud-access-control

# 서비스 상태 확인
sudo systemctl status cloud-access-control
```

## 🔧 **배포 스크립트 사용법**

### **1. 스크립트 권한 설정**
```bash
chmod +x frontend_flask/deploy.sh
chmod +x frontend_flask/ssl-renew.sh
```

### **2. 배포 명령어**
```bash
# 서비스 시작
sudo ./deploy.sh start

# 서비스 중지
sudo ./deploy.sh stop

# 서비스 재시작
sudo ./deploy.sh restart

# 상태 확인
sudo ./deploy.sh status

# 새 버전 배포
sudo ./deploy.sh deploy
```

## 📊 **모니터링 및 로그**

### **1. 로그 위치**
- **Gunicorn**: `/var/log/gunicorn/`
- **Nginx**: `/var/log/nginx/`
- **SSL 갱신**: `/var/log/ssl-renew.log`

### **2. 로그 확인**
```bash
# Gunicorn 로그
sudo tail -f /var/log/gunicorn/error.log

# Nginx 로그
sudo tail -f /var/log/nginx/cloud-access-control.error.log

# 실시간 접근 로그
sudo tail -f /var/log/nginx/cloud-access-control.access.log
```

### **3. 서비스 상태 확인**
```bash
# Gunicorn 상태
sudo systemctl status cloud-access-control

# Nginx 상태
sudo systemctl status nginx

# 포트 사용 현황
sudo netstat -tlnp | grep -E ':(80|443|8000)'
```

## 🔒 **보안 설정**

### **1. 방화벽 설정**
```bash
# UFW 방화벽 설정
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
sudo ufw allow 'Nginx Full'
sudo ufw enable
```

### **2. SSL 보안 강화**
```bash
# SSL 설정 확인
sudo nginx -t
sudo systemctl reload nginx

# SSL 테스트
curl -I https://your-domain.com
```

### **3. 파일 권한 설정**
```bash
# 프로젝트 디렉토리 권한
sudo chown -R www-data:www-data /var/www/cloud-access-control
sudo chmod -R 755 /var/www/cloud-access-control

# 환경 변수 파일 보호
sudo chmod 600 /var/www/cloud-access-control/frontend_flask/.env
```

## 🚨 **문제 해결**

### **1. 일반적인 문제들**

#### **Gunicorn 서비스 시작 실패**
```bash
# 로그 확인
sudo journalctl -u cloud-access-control -f

# 권한 문제 확인
sudo chown -R www-data:www-data /var/www/cloud-access-control
```

#### **Nginx 설정 오류**
```bash
# 설정 파일 문법 검사
sudo nginx -t

# 설정 파일 권한 확인
sudo ls -la /etc/nginx/sites-enabled/
```

#### **SSL 인증서 문제**
```bash
# 인증서 상태 확인
sudo certbot certificates

# 수동 갱신 시도
sudo certbot renew --dry-run
```

### **2. 성능 최적화**
```bash
# Gunicorn 워커 수 조정
# gunicorn.conf.py에서 workers 설정 수정

# Nginx 버퍼 크기 조정
# nginx.conf에서 proxy_buffer_size 조정
```

## 📈 **백업 및 복구**

### **1. 정기 백업**
```bash
# 프로젝트 백업
sudo tar -czf /backup/cloud-access-control-$(date +%Y%m%d).tar.gz /var/www/cloud-access-control

# 환경 변수 백업
sudo cp /var/www/cloud-access-control/frontend_flask/.env /backup/env-$(date +%Y%m%d).backup
```

### **2. 복구 절차**
```bash
# 백업에서 복구
sudo tar -xzf /backup/cloud-access-control-YYYYMMDD.tar.gz -C /

# 서비스 재시작
sudo ./deploy.sh restart
```

## 🎯 **배포 체크리스트**

- [ ] 시스템 패키지 설치 완료
- [ ] 프로젝트 코드 배포 완료
- [ ] 환경 변수 설정 완료
- [ ] SSL 인증서 발급 완료
- [ ] Nginx 설정 완료
- [ ] Gunicorn 서비스 설정 완료
- [ ] 방화벽 설정 완료
- [ ] 로그 디렉토리 생성 완료
- [ ] 파일 권한 설정 완료
- [ ] 서비스 테스트 완료

## 📞 **지원 및 문의**

문제가 발생하거나 추가 지원이 필요한 경우:
1. 로그 파일 확인
2. 서비스 상태 확인
3. 네트워크 연결 확인
4. 권한 설정 확인
