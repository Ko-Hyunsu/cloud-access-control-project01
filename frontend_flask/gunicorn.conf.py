"""
Gunicorn 설정 파일
"""

import multiprocessing
import os

# 서버 소켓
bind = "127.0.0.1:8000"  # Nginx와 통신할 포트
backlog = 2048

# 워커 프로세스
workers = multiprocessing.cpu_count() * 2 + 1
worker_class = "sync"
worker_connections = 1000
max_requests = 1000
max_requests_jitter = 50
preload_app = True

# 타임아웃 설정
timeout = 30
keepalive = 2
graceful_timeout = 30

# 로깅
accesslog = "/var/log/gunicorn/access.log"
errorlog = "/var/log/gunicorn/error.log"
loglevel = "info"
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s"'

# 프로세스 이름
proc_name = "cloud-access-control"

# 사용자/그룹 (보안)
user = "www-data"
group = "www-data"

# 환경 변수
raw_env = [
    "FLASK_ENV=production",
    "FLASK_APP=flask_web.py"
]

# 헤더 설정 (HTTPS 프록시)
forwarded_allow_ips = "127.0.0.1"
secure_scheme_headers = {
    'X-FORWARDED-PROTOCOL': 'ssl',
    'X-FORWARDED-PROTO': 'https',
    'X-FORWARDED-SSL': 'on'
}
