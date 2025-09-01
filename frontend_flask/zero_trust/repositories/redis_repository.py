"""
Redis Repository
"""

import redis
import json
import os
import logging
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)


class RedisRepository:
    """Redis 데이터 접근 계층"""
    
    def __init__(self):
        self.host = os.environ.get('REDIS_HOST', 'localhost')
        self.port = int(os.environ.get('REDIS_PORT', 6379))
        self.db = int(os.environ.get('REDIS_DB', 0))
        self.password = os.environ.get('REDIS_PASSWORD')
        
        self.client = redis.Redis(
            host=self.host,
            port=self.port,
            db=self.db,
            password=self.password,
            decode_responses=True
        )
        
        # 연결 테스트
        try:
            self.client.ping()
            logger.info(f"Redis connected: {self.host}:{self.port}")
        except redis.ConnectionError as e:
            logger.warning(f"Redis connection failed: {e} - continuing without Redis")
            self.client = None
    
    def get(self, key: str) -> Optional[str]:
        """키 조회"""
        if not self.client:
            return None
        try:
            return self.client.get(key)
        except redis.RedisError as e:
            logger.error(f"Failed to get key {key}: {e}")
            return None
    
    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """키 설정"""
        if not self.client:
            return False
        try:
            if isinstance(value, (dict, list)):
                value = json.dumps(value)
            
            if ttl:
                return self.client.setex(key, ttl, value)
            else:
                return self.client.set(key, value)
        except redis.RedisError as e:
            logger.error(f"Failed to set key {key}: {e}")
            return False
    
    def delete(self, key: str) -> bool:
        """키 삭제"""
        try:
            return self.client.delete(key) > 0
        except redis.RedisError as e:
            logger.error(f"Failed to delete key {key}: {e}")
            return False
    
    def exists(self, key: str) -> bool:
        """키 존재 확인"""
        try:
            return self.client.exists(key) > 0
        except redis.RedisError as e:
            logger.error(f"Failed to check key {key}: {e}")
            return False
    
    def expire(self, key: str, ttl: int) -> bool:
        """TTL 설정"""
        try:
            return self.client.expire(key, ttl)
        except redis.RedisError as e:
            logger.error(f"Failed to set TTL for key {key}: {e}")
            return False
    
    def ttl(self, key: str) -> int:
        """키 TTL 조회"""
        try:
            return self.client.ttl(key)
        except redis.RedisError as e:
            logger.error(f"Failed to get TTL for key {key}: {e}")
            return -1
    
    def incr(self, key: str, amount: int = 1) -> Optional[int]:
        """키 증가"""
        try:
            return self.client.incr(key, amount)
        except redis.RedisError as e:
            logger.error(f"Failed to increment key {key}: {e}")
            return None
    
    def decr(self, key: str, amount: int = 1) -> Optional[int]:
        """키 감소"""
        try:
            return self.client.decr(key, amount)
        except redis.RedisError as e:
            logger.error(f"Failed to decrement key {key}: {e}")
            return None
    
    def hget(self, name: str, key: str) -> Optional[str]:
        """해시 키 조회"""
        try:
            return self.client.hget(name, key)
        except redis.RedisError as e:
            logger.error(f"Failed to get hash key {name}:{key}: {e}")
            return None
    
    def hset(self, name: str, key: str, value: Any) -> bool:
        """해시 키 설정"""
        try:
            if isinstance(value, (dict, list)):
                value = json.dumps(value)
            return self.client.hset(name, key, value)
        except redis.RedisError as e:
            logger.error(f"Failed to set hash key {name}:{key}: {e}")
            return False
    
    def hgetall(self, name: str) -> Dict[str, str]:
        """해시 전체 조회"""
        try:
            return self.client.hgetall(name)
        except redis.RedisError as e:
            logger.error(f"Failed to get all hash keys {name}: {e}")
            return {}
    
    def hdel(self, name: str, *keys) -> int:
        """해시 키 삭제"""
        try:
            return self.client.hdel(name, *keys)
        except redis.RedisError as e:
            logger.error(f"Failed to delete hash keys {name}: {e}")
            return 0
    
    def lpush(self, name: str, *values) -> Optional[int]:
        """리스트 왼쪽 삽입"""
        try:
            return self.client.lpush(name, *values)
        except redis.RedisError as e:
            logger.error(f"Failed to lpush to list {name}: {e}")
            return None
    
    def rpush(self, name: str, *values) -> Optional[int]:
        """리스트 오른쪽 삽입"""
        try:
            return self.client.rpush(name, *values)
        except redis.RedisError as e:
            logger.error(f"Failed to rpush to list {name}: {e}")
            return None
    
    def lpop(self, name: str) -> Optional[str]:
        """리스트 왼쪽 제거"""
        try:
            return self.client.lpop(name)
        except redis.RedisError as e:
            logger.error(f"Failed to lpop from list {name}: {e}")
            return None
    
    def rpop(self, name: str) -> Optional[str]:
        """리스트 오른쪽 제거"""
        try:
            return self.client.rpop(name)
        except redis.RedisError as e:
            logger.error(f"Failed to rpop from list {name}: {e}")
            return None
    
    def lrange(self, name: str, start: int, end: int) -> List[str]:
        """리스트 범위 조회"""
        try:
            return self.client.lrange(name, start, end)
        except redis.RedisError as e:
            logger.error(f"Failed to get list range {name}: {e}")
            return []
    
    def sadd(self, name: str, *values) -> Optional[int]:
        """세트에 값 추가"""
        try:
            return self.client.sadd(name, *values)
        except redis.RedisError as e:
            logger.error(f"Failed to add to set {name}: {e}")
            return None
    
    def srem(self, name: str, *values) -> Optional[int]:
        """세트에서 값 제거"""
        try:
            return self.client.srem(name, *values)
        except redis.RedisError as e:
            logger.error(f"Failed to remove from set {name}: {e}")
            return None
    
    def smembers(self, name: str) -> set:
        """세트 전체 조회"""
        try:
            return self.client.smembers(name)
        except redis.RedisError as e:
            logger.error(f"Failed to get set members {name}: {e}")
            return set()
    
    def publish(self, channel: str, message: str) -> Optional[int]:
        """채널에 메시지 발행"""
        try:
            return self.client.publish(channel, message)
        except redis.RedisError as e:
            logger.error(f"Failed to publish to channel {channel}: {e}")
            return None
    
    def subscribe(self, *channels):
        """채널 구독"""
        try:
            pubsub = self.client.pubsub()
            pubsub.subscribe(*channels)
            return pubsub
        except redis.RedisError as e:
            logger.error(f"Failed to subscribe to channels {channels}: {e}")
            return None
    
    def close(self):
        """연결 종료"""
        try:
            self.client.close()
            logger.info("Redis connection closed")
        except Exception as e:
            logger.error(f"Failed to close Redis connection: {e}")
    
    def health_check(self) -> bool:
        """연결 상태 확인"""
        try:
            return self.client.ping()
        except redis.RedisError:
            return False
