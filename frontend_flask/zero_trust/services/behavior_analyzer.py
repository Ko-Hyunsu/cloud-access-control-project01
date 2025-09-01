"""
?�용???�동 ?�턴 분석 ?�비??
"""

import json
import time
import numpy as np
from collections import defaultdict
from typing import Dict, List
from datetime import datetime, timedelta

from repositories.redis_repository import RedisRepository
from utils.logger import get_logger
from config.constants import (
    DANGEROUS_SEQUENCES,
    NORMAL_SEQUENCES,
    BEHAVIOR_HISTORY_SIZE,
    BEHAVIOR_HISTORY_TTL
)

logger = get_logger(__name__)


class UserBehaviorAnalyzer:
    """?�용???�동 ?�턴 분석"""
    
    def __init__(self):
        self.redis_repo = RedisRepository()
        
    def analyze_pattern(self, user_id: str, current_behavior: Dict) -> Dict:
        """
        ?�용?�의 ?�재 ?�동???�소 ?�턴�?비교
        
        Args:
            user_id: ?�용??ID
            current_behavior: ?�재 ?�동 ?�이??
            
        Returns:
            {
                'anomaly_score': float,  # ?�상 ?�수 (0-100)
                'anomalies': List[str],  # 감�????�상 ?�턴
                'confidence': float       # ?�뢰??
            }
        """
        # ?�용???�스?�리 ?�이??로드
        history = self._load_user_history(user_id)
        
        if len(history) < 10:
            # 충분???�이?��? ?�는 경우
            self._record_behavior(user_id, current_behavior)
            return {
                'anomaly_score': 30,
                'anomalies': ['Insufficient history'],
                'confidence': 0.3
            }
        
        anomalies = []
        anomaly_scores = []
        
        # 1. ?�근 ?�간 ?�턴 분석
        time_anomaly = self._analyze_time_pattern(history, current_behavior)
        if time_anomaly > 50:
            anomalies.append('Unusual access time')
            anomaly_scores.append(time_anomaly)
        
        # 2. ?�근 빈도 분석
        frequency_anomaly = self._analyze_frequency_pattern(history, current_behavior)
        if frequency_anomaly > 50:
            anomalies.append('Abnormal access frequency')
            anomaly_scores.append(frequency_anomaly)
        
        # 3. 리소???�근 ?�턴 분석
        resource_anomaly = self._analyze_resource_pattern(history, current_behavior)
        if resource_anomaly > 50:
            anomalies.append('Unusual resource access')
            anomaly_scores.append(resource_anomaly)
        
        # 4. 지리적 ?�턴 분석
        geo_anomaly = self._analyze_geo_pattern(history, current_behavior)
        if geo_anomaly > 50:
            anomalies.append('Unusual location')
            anomaly_scores.append(geo_anomaly)
        
        # 5. ?�동 ?�퀀??분석
        sequence_anomaly = self._analyze_action_sequence(history, current_behavior)
        if sequence_anomaly > 50:
            anomalies.append('Abnormal action sequence')
            anomaly_scores.append(sequence_anomaly)
        
        # 6. ?�도 ?�상 ?��? (빠른 ?�속 ?�근)
        velocity_anomaly = self._analyze_velocity(history, current_behavior)
        if velocity_anomaly > 50:
            anomalies.append('Suspicious velocity')
            anomaly_scores.append(velocity_anomaly)
        
        # 종합 ?�수 계산
        if anomaly_scores:
            final_score = np.mean(anomaly_scores)
        else:
            final_score = 0
        
        # ?�재 ?�동 기록
        self._record_behavior(user_id, current_behavior)
        
        # ?�뢰??계산 (?�이?��? 많을?�록 ?�음)
        confidence = min(1.0, len(history) / 100)
        
        logger.debug(f"?�동 분석 ?�료: User={user_id}, Score={final_score:.1f}, Anomalies={anomalies}")
        
        return {
            'anomaly_score': final_score,
            'anomalies': anomalies,
            'confidence': confidence
        }
    
    def _analyze_time_pattern(self, history: List[Dict], current: Dict) -> float:
        """?�간 ?�턴 ?�상 ?��?"""
        historical_hours = [h.get('hour', 0) for h in history[-100:]]
        current_hour = current.get('hour', 0)
        
        if not historical_hours:
            return 0
        
        # ?�간?��?빈도 계산
        hour_counts = defaultdict(int)
        for hour in historical_hours:
            hour_counts[hour] += 1
        
        total_accesses = len(historical_hours)
        hour_probability = hour_counts.get(current_hour, 0) / total_accesses if total_accesses > 0 else 0
        
        # ?�률????��?�록 ?�상 ?�수 ?�음
        anomaly_score = (1 - hour_probability) * 100
        
        # 주말/?�일 ?�턴??고려
        historical_weekdays = [h.get('weekday', 0) for h in history[-100:]]
        current_weekday = current.get('weekday', 0)
        
        if current_weekday >= 5:  # 주말
            weekend_ratio = sum(1 for w in historical_weekdays if w >= 5) / len(historical_weekdays)
            if weekend_ratio < 0.1:  # ?�소 주말 ?�근??거의 ?�음
                anomaly_score = min(100, anomaly_score + 30)
        
        return min(100, anomaly_score)
    
    def _analyze_frequency_pattern(self, history: List[Dict], current: Dict) -> float:
        """?�근 빈도 ?�상 ?��?"""
        current_time = current.get('timestamp', time.time())
        
        # 최근 1?�간, 24?�간 ???�근 ?�수
        hour_ago = current_time - 3600
        day_ago = current_time - 86400
        
        recent_hour = [h for h in history if h.get('timestamp', 0) > hour_ago]
        recent_day = [h for h in history if h.get('timestamp', 0) > day_ago]
        
        # ?�균 ?�간???�근 ?�수 계산
        if len(history) > 1:
            time_range = max(h.get('timestamp', 0) for h in history) - min(h.get('timestamp', 0) for h in history)
            hours_range = time_range / 3600 if time_range > 0 else 1
            avg_hourly = len(history) / hours_range
        else:
            avg_hourly = 1
        
        current_hourly = len(recent_hour) + 1
        
        # ?�균 ?��??�재 빈도
        if avg_hourly > 0:
            frequency_ratio = current_hourly / avg_hourly
            if frequency_ratio > 5:  # ?�균??5�??�상
                return min(100, frequency_ratio * 10)
            elif frequency_ratio > 3:  # ?�균??3�??�상
                return min(80, frequency_ratio * 15)
        
        # ?�시�???과도???�근
        if len(recent_hour) > 20:
            return 90
        elif len(recent_hour) > 10:
            return 70
        
        return 0
    
    def _analyze_resource_pattern(self, history: List[Dict], current: Dict) -> float:
        """리소???�근 ?�턴 ?�상 ?��?"""
        historical_resources = [h.get('resource', '') for h in history[-200:] if h.get('resource')]
        current_resource = current.get('resource', '')
        
        if not current_resource:
            return 0
        
        # 리소???�근 빈도
        resource_counts = defaultdict(int)
        for resource in historical_resources:
            resource_counts[resource] += 1
        
        # 처음 ?�근?�는 리소?�인지 ?�인
        if current_resource not in resource_counts:
            # 리소?�의 민감??체크
            sensitive_keywords = ['admin', 'config', 'secret', 'key', 'password', 'token', 'financial', 'customer']
            resource_lower = current_resource.lower()
            
            for keyword in sensitive_keywords:
                if keyword in resource_lower:
                    return 80  # 민감????리소??
            
            return 40  # ?�반 ??리소??
        
        # ?�소?� ?�른 ?�턴
        total_accesses = len(historical_resources)
        resource_probability = resource_counts[current_resource] / total_accesses if total_accesses > 0 else 0
        
        if resource_probability < 0.01:  # 매우 ?�물�??�근?�는 리소??
            return 60
        
        return 0
    
    def _analyze_geo_pattern(self, history: List[Dict], current: Dict) -> float:
        """지리적 ?�턴 ?�상 ?��?"""
        historical_ips = [h.get('ip', '') for h in history[-100:] if h.get('ip')]
        current_ip = current.get('ip', '')
        
        historical_locations = [h.get('location', '') for h in history[-100:] if h.get('location')]
        current_location = current.get('location', '')
        
        # IP 변�??�턴
        if current_ip and current_ip not in historical_ips:
            # ?�로??IP?�서 ?�근
            unique_ips = set(historical_ips)
            if len(unique_ips) <= 2:  # ?�소 1-2�?IP�??�용
                return 70
            else:
                return 40
        
        # ?�치 변�??�턴
        if current_location and historical_locations:
            location_counts = defaultdict(int)
            for loc in historical_locations:
                location_counts[loc] += 1
            
            if current_location not in location_counts:
                # ?�로???�치
                if len(location_counts) == 1:  # ?�소 ??곳에?�만 ?�근
                    return 80
                else:
                    return 50
        
        return 0
    
    def _analyze_action_sequence(self, history: List[Dict], current: Dict) -> float:
        """?�동 ?�퀀???�상 ?��?"""
        # 최근 10�??�션 ?�퀀??
        recent_actions = [h.get('action', '') for h in history[-10:] if h.get('action')]
        current_action = current.get('action', '')
        
        if not current_action or len(recent_actions) < 3:
            return 0
        
        # ?�재 ?�퀀??구성
        current_sequence = recent_actions[-4:] + [current_action]
        
        # ?�험???�퀀???�턴 체크
        for dangerous in DANGEROUS_SEQUENCES:
            if self._is_subsequence(dangerous, current_sequence):
                logger.warning(f"?�험???�퀀??감�?: {dangerous}")
                return 90
        
        # ?�상 ?�턴�?비교
        for normal in NORMAL_SEQUENCES:
            if self._is_subsequence(normal[:len(current_sequence)], current_sequence):
                return 0  # ?�상 ?�턴
        
        # 반복?�인 ?�턴 감�?
        if len(set(recent_actions[-5:])) == 1:  # 같�? ?�션 5�?반복
            return 70
        
        return 20  # ?�간 비정??
    
    def _analyze_velocity(self, history: List[Dict], current: Dict) -> float:
        """?�도 ?�상 ?��? (?�무 빠른 ?�속 ?�근)"""
        current_time = current.get('timestamp', time.time())
        
        # 최근 ?�근 ?�간??
        recent_times = sorted([h.get('timestamp', 0) for h in history[-10:]])
        
        if not recent_times:
            return 0
        
        # 마�?�??�근과의 ?�간 차이
        time_since_last = current_time - recent_times[-1]
        
        if time_since_last < 1:  # 1�??�내 ?�접�?
            return 90
        elif time_since_last < 5:  # 5�??�내
            return 70
        elif time_since_last < 10:  # 10�??�내
            return 50
        
        # ?�균 ?�근 간격 계산
        if len(recent_times) > 1:
            intervals = np.diff(recent_times)
            avg_interval = np.mean(intervals)
            
            if time_since_last < avg_interval * 0.1:  # ?�균??10% 미만
                return 60
        
        return 0
    
    def _is_subsequence(self, pattern: List[str], sequence: List[str]) -> bool:
        """?�턴???�퀀?�의 부�??�열?��? ?�인"""
        it = iter(sequence)
        return all(action in it for action in pattern)
    
    def _load_user_history(self, user_id: str) -> List[Dict]:
        """?�용???�스?�리 로드"""
        history_key = f"user_history:{user_id}"
        raw_history = self.redis_repo.lrange(history_key, 0, BEHAVIOR_HISTORY_SIZE - 1)
        
        history = []
        for item in raw_history:
            try:
                if isinstance(item, str):
                    history.append(json.loads(item))
                else:
                    history.append(item)
            except json.JSONDecodeError:
                logger.warning(f"Invalid history item for user {user_id}")
                continue
        
        return history
    
    def _record_behavior(self, user_id: str, behavior: Dict):
        """?�동 기록"""
        history_key = f"user_history:{user_id}"
        
        # ?�?�스?�프 추�?
        if 'timestamp' not in behavior:
            behavior['timestamp'] = time.time()
        
        # Redis???�??
        self.redis_repo.lpush(history_key, behavior)
        
        # ?�기 ?�한
        self.redis_repo.ltrim(history_key, 0, BEHAVIOR_HISTORY_SIZE - 1)
        
        # TTL ?�정
        self.redis_repo.expire(history_key, BEHAVIOR_HISTORY_TTL)
        
        logger.debug(f"?�동 기록: User={user_id}")
