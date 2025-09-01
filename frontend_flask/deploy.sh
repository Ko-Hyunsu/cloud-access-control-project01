#!/bin/bash

# Cloud Access Control 배포 스크립트
# 사용법: ./deploy.sh [start|stop|restart|status|deploy]

set -e

# 설정
PROJECT_NAME="cloud-access-control"
PROJECT_DIR="/var/www/cloud-access-control"
SERVICE_NAME="cloud-access-control"
NGINX_SITE="cloud-access-control"

# 색상 정의
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 로그 함수
log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# 권한 확인
check_permissions() {
    if [[ $EUID -ne 0 ]]; then
        log_error "이 스크립트는 root 권한으로 실행해야 합니다."
        exit 1
    fi
}

# 서비스 상태 확인
check_service_status() {
    if systemctl is-active --quiet $SERVICE_NAME; then
        log_info "Gunicorn 서비스가 실행 중입니다."
        return 0
    else
        log_warn "Gunicorn 서비스가 실행되지 않고 있습니다."
        return 1
    fi
}

# Nginx 상태 확인
check_nginx_status() {
    if systemctl is-active --quiet nginx; then
        log_info "Nginx가 실행 중입니다."
        return 0
    else
        log_warn "Nginx가 실행되지 않고 있습니다."
        return 1
    fi
}

# 서비스 시작
start_service() {
    log_info "Gunicorn 서비스를 시작합니다..."
    
    # 서비스 파일 복사
    if [[ ! -f "/etc/systemd/system/$SERVICE_NAME.service" ]]; then
        cp "$PROJECT_DIR/frontend_flask/$SERVICE_NAME.service" "/etc/systemd/system/"
        systemctl daemon-reload
        log_info "서비스 파일이 설치되었습니다."
    fi
    
    # 서비스 시작
    systemctl start $SERVICE_NAME
    systemctl enable $SERVICE_NAME
    
    if check_service_status; then
        log_info "Gunicorn 서비스가 성공적으로 시작되었습니다."
    else
        log_error "Gunicorn 서비스 시작에 실패했습니다."
        exit 1
    fi
}

# 서비스 중지
stop_service() {
    log_info "Gunicorn 서비스를 중지합니다..."
    systemctl stop $SERVICE_NAME
    systemctl disable $SERVICE_NAME
    log_info "Gunicorn 서비스가 중지되었습니다."
}

# 서비스 재시작
restart_service() {
    log_info "Gunicorn 서비스를 재시작합니다..."
    systemctl restart $SERVICE_NAME
    
    if check_service_status; then
        log_info "Gunicorn 서비스가 성공적으로 재시작되었습니다."
    else
        log_error "Gunicorn 서비스 재시작에 실패했습니다."
        exit 1
    fi
}

# 서비스 상태
show_status() {
    log_info "=== 서비스 상태 ==="
    systemctl status $SERVICE_NAME --no-pager -l
    
    echo
    log_info "=== Nginx 상태 ==="
    systemctl status nginx --no-pager -l
    
    echo
    log_info "=== 포트 사용 현황 ==="
    netstat -tlnp | grep -E ':(80|443|8000)'
    
    echo
    log_info "=== 로그 확인 ==="
    if [[ -f "/var/log/gunicorn/error.log" ]]; then
        echo "Gunicorn 에러 로그 (최근 10줄):"
        tail -10 /var/log/gunicorn/error.log
    fi
    
    if [[ -f "/var/log/nginx/cloud-access-control.error.log" ]]; then
        echo "Nginx 에러 로그 (최근 10줄):"
        tail -10 /var/log/nginx/cloud-access-control.error.log
    fi
}

# 배포
deploy() {
    log_info "새로운 버전을 배포합니다..."
    
    # 프로젝트 디렉토리로 이동
    cd $PROJECT_DIR
    
    # Git에서 최신 코드 가져오기
    if [[ -d ".git" ]]; then
        log_info "Git에서 최신 코드를 가져옵니다..."
        git pull origin main
    fi
    
    # 가상환경 활성화
    if [[ ! -d "venv" ]]; then
        log_info "가상환경을 생성합니다..."
        python3 -m venv venv
    fi
    
    source venv/bin/activate
    
    # 의존성 설치
    log_info "Python 의존성을 설치합니다..."
    pip install -r frontend_flask/requirements.txt
    
    # 로그 디렉토리 생성
    mkdir -p /var/log/gunicorn
    chown www-data:www-data /var/log/gunicorn
    
    # 정적 파일 디렉토리 생성
    mkdir -p frontend_flask/static
    
    # 서비스 재시작
    restart_service
    
    # Nginx 설정 테스트 및 재시작
    if nginx -t; then
        systemctl reload nginx
        log_info "Nginx 설정이 업데이트되었습니다."
    else
        log_error "Nginx 설정에 오류가 있습니다."
        exit 1
    fi
    
    log_info "배포가 완료되었습니다!"
}

# 메인 함수
main() {
    check_permissions
    
    case "${1:-}" in
        start)
            start_service
            ;;
        stop)
            stop_service
            ;;
        restart)
            restart_service
            ;;
        status)
            show_status
            ;;
        deploy)
            deploy
            ;;
        *)
            echo "사용법: $0 {start|stop|restart|status|deploy}"
            echo
            echo "명령어:"
            echo "  start   - Gunicorn 서비스 시작"
            echo "  stop    - Gunicorn 서비스 중지"
            echo "  restart - Gunicorn 서비스 재시작"
            echo "  status  - 서비스 상태 확인"
            echo "  deploy  - 새로운 버전 배포"
            exit 1
            ;;
    esac
}

# 스크립트 실행
main "$@"
