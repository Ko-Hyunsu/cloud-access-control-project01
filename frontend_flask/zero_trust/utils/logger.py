"""
로깅 ?�정
"""

import logging
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict
from pythonjsonlogger import jsonlogger


class CustomJsonFormatter(jsonlogger.JsonFormatter):
    """커스?� JSON ?�맷??""
    
    def add_fields(self, log_record: Dict, record: logging.LogRecord, message_dict: Dict):
        super(CustomJsonFormatter, self).add_fields(log_record, record, message_dict)
        
        # 추�? ?�드
        log_record['timestamp'] = datetime.utcnow().isoformat()
        log_record['level'] = record.levelname
        log_record['logger'] = record.name
        log_record['function'] = record.funcName
        log_record['line'] = record.lineno
        
        # ?�경 ?�보
        log_record['environment'] = os.environ.get('STAGE', 'local')
        
        # AWS Lambda 컨텍?�트 (?�는 경우)
        if hasattr(record, 'aws_request_id'):
            log_record['aws_request_id'] = record.aws_request_id


def get_logger(name: str) -> logging.Logger:
    """로거 ?�스?�스 ?�성"""
    
    logger = logging.getLogger(name)
    
    # ?��? ?�들?��? ?�으�?반환
    if logger.handlers:
        return logger
    
    # 로그 ?�벨 ?�정
    log_level = os.environ.get('LOG_LEVEL', 'INFO')
    logger.setLevel(getattr(logging, log_level))
    
    # ?�들???�성
    handler = logging.StreamHandler(sys.stdout)
    
    # ?�맷 ?�정
    log_format = os.environ.get('LOG_FORMAT', 'json')
    
    if log_format == 'json':
        formatter = CustomJsonFormatter(
            '%(timestamp)s %(level)s %(name)s %(message)s',
            rename_fields={'msg': 'message'}
        )
    else:
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
    
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    # 중복 로그 방�?
    logger.propagate = False
    
    return logger


def log_performance(func):
    """?�능 측정 ?�코?�이??""
    import time
    import functools
    
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        logger = get_logger(func.__module__)
        
        start_time = time.time()
        logger.debug(f"Starting {func.__name__}")
        
        try:
            result = func(*args, **kwargs)
            elapsed = time.time() - start_time
            logger.info(f"{func.__name__} completed in {elapsed:.3f}s")
            return result
            
        except Exception as e:
            elapsed = time.time() - start_time
            logger.error(f"{func.__name__} failed after {elapsed:.3f}s: {str(e)}")
            raise
    
    return wrapper


def log_audit(action: str, user_id: str, details: Dict[str, Any]):
    """감사 로그 기록"""
    logger = get_logger('audit')
    
    audit_entry = {
        'action': action,
        'user_id': user_id,
        'details': details,
        'timestamp': datetime.utcnow().isoformat()
    }
    
    logger.info(json.dumps(audit_entry))
