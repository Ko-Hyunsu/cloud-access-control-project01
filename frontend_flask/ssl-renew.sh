#!/bin/bash

# SSL 인증서 자동 갱신 스크립트
# crontab에 추가하여 자동 실행: 0 12 * * * /var/www/cloud-access-control/frontend_flask/ssl-renew.sh

set -e

# 설정
DOMAIN="your-domain.com"
PROJECT_DIR="/var/www/cloud-access-control"
LOG_FILE="/var/log/ssl-renew.log"

# 로그 함수
log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" | tee -a $LOG_FILE
}

# 메인 함수
main() {
    log "SSL 인증서 갱신을 시작합니다..."
    
    # certbot으로 인증서 갱신 시도
    if certbot renew --quiet --deploy-hook "systemctl reload nginx"; then
        log "SSL 인증서가 성공적으로 갱신되었습니다."
        
        # Nginx 설정 테스트 및 재시작
        if nginx -t; then
            systemctl reload nginx
            log "Nginx가 SSL 인증서 갱신으로 재시작되었습니다."
        else
            log "ERROR: Nginx 설정에 오류가 있습니다."
            exit 1
        fi
    else
        log "ERROR: SSL 인증서 갱신에 실패했습니다."
        exit 1
    fi
    
    log "SSL 인증서 갱신이 완료되었습니다."
}

# 스크립트 실행
main "$@"
