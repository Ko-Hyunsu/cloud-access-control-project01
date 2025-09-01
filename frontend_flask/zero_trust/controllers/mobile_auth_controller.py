"""
모바일 인증 컨트롤러
"""

import json
from typing import Dict, Any
from flask import request, jsonify, render_template, session
from fido2 import cbor

from zero_trust.services.webauthn_service import WebAuthnService
import logging
from zero_trust.config.settings import Settings

logger = logging.getLogger(__name__)


class MobileAuthController:
    """모바일 인증 컨트롤러"""
    
    def __init__(self):
        self.webauthn_service = WebAuthnService()
    
    def show_mobile_auth_page(self, auth_token: str):
        """모바일 인증 페이지 표시"""
        try:
            # 인증 세션 조회
            auth_session = self.webauthn_service.get_auth_session(auth_token)
            if not auth_session:
                return "인증 세션이 만료되었거나 존재하지 않습니다.", 404
            
            return render_template(
                'mobile_auth.html',
                auth_token=auth_token,
                risk_level=auth_session.get('risk_level', 'UNKNOWN'),
                user_id=auth_session.get('user_id', ''),
                request_id=auth_session.get('request_id', '')
            )
            
        except Exception as e:
            logger.error(f"모바일 인증 페이지 표시 실패: {str(e)}", exc_info=True)
            return "오류가 발생했습니다.", 500
    
    def verify_user(self, auth_token: str, username: str):
        """사용자 확인"""
        try:
            # 인증 세션 조회
            auth_session = self.webauthn_service.get_auth_session(auth_token)
            if not auth_session:
                return jsonify({"error": "인증 세션이 만료되었습니다"}), 400
            
            # 사용자 ID 확인
            if auth_session.get('user_id') != username:
                return jsonify({"error": "사용자 ID가 일치하지 않습니다"}), 400
            
            # 세션 업데이트
            self.webauthn_service.update_auth_session(auth_token, {
                'username': username,
                'user_verified': True
            })
            
            logger.info(f"사용자 확인 완료: auth_token={auth_token}, username={username}")
            return jsonify({"status": "ok"})
            
        except Exception as e:
            logger.error(f"사용자 확인 실패: {str(e)}", exc_info=True)
            return jsonify({"error": "사용자 확인에 실패했습니다"}), 500
    
    def fingerprint_begin(self, auth_token: str):
        """지문인식 시작"""
        try:
            # 인증 세션 조회
            auth_session = self.webauthn_service.get_auth_session(auth_token)
            if not auth_session:
                return jsonify({"error": "인증 세션이 만료되었습니다"}), 400
            
            username = auth_session.get('username')
            if not username:
                return jsonify({"error": "사용자 확인이 필요합니다"}), 400
            
            # 지문인식 시작
            options = self.webauthn_service.authenticate_begin(username)
            
            logger.info(f"지문인식 시작: auth_token={auth_token}, username={username}")
            return jsonify(options)
            
        except Exception as e:
            logger.error(f"지문인식 시작 실패: {str(e)}", exc_info=True)
            return jsonify({"error": "지문인식 시작에 실패했습니다"}), 500
    
    def fingerprint_complete(self, auth_token: str):
        """지문인식 완료"""
        try:
            # 인증 세션 조회
            auth_session = self.webauthn_service.get_auth_session(auth_token)
            if not auth_session:
                return jsonify({"error": "인증 세션이 만료되었습니다"}), 400
            
            username = auth_session.get('username')
            if not username:
                return jsonify({"error": "사용자 확인이 필요합니다"}), 400
            
            # CBOR 데이터 디코딩
            data = cbor.decode(request.get_data())
            
            # assertion response 구성
            assertion_response = {
                "id": data["credentialId"],
                "rawId": data["credentialId"],
                "type": "public-key",
                "response": {
                    "clientDataJSON": data["clientDataJSON"],
                    "authenticatorData": data["authenticatorData"],
                    "signature": data["signature"],
                },
            }
            
            # 지문인식 완료
            success = self.webauthn_service.authenticate_complete(username, assertion_response)
            
            if success:
                # 인증 세션 업데이트
                self.webauthn_service.update_auth_session(auth_token, {
                    'fingerprint_verified': True,
                    'status': 'completed'
                })
                
                logger.info(f"지문인식 완료: auth_token={auth_token}, username={username}")
                return jsonify({"status": "ok"})
            else:
                return jsonify({"error": "지문인식에 실패했습니다"}), 400
                
        except Exception as e:
            logger.error(f"지문인식 완료 실패: {str(e)}", exc_info=True)
            return jsonify({"error": "지문인식 완료에 실패했습니다"}), 500
    
    def notify_auth_complete(self, auth_token: str):
        """인증 완료 알림"""
        try:
            # 인증 세션 조회
            auth_session = self.webauthn_service.get_auth_session(auth_token)
            if not auth_session:
                return jsonify({"error": "인증 세션이 만료되었습니다"}), 400
            
            # 인증 상태 확인
            if auth_session.get('status') != 'completed':
                return jsonify({"error": "인증이 완료되지 않았습니다"}), 400
            
            # PC에 인증 완료 알림 (Redis pub/sub 또는 WebSocket 사용)
            notification_key = f"auth_complete:{auth_session.get('request_id')}"
            notification_data = {
                'status': 'completed',
                'user_id': auth_session.get('user_id'),
                'auth_token': auth_token,
                'completed_at': auth_session.get('expires_at')
            }
            
            # Redis에 알림 저장 (PC에서 폴링)
            from zero_trust.repositories.redis_repository import RedisRepository
            redis_repo = RedisRepository()
            redis_repo.set(notification_key, json.dumps(notification_data), ttl=300)  # 5분
            
            logger.info(f"인증 완료 알림: auth_token={auth_token}, request_id={auth_session.get('request_id')}")
            return jsonify({"status": "ok"})
            
        except Exception as e:
            logger.error(f"인증 완료 알림 실패: {str(e)}", exc_info=True)
            return jsonify({"error": "알림 전송에 실패했습니다"}), 500
    
    def check_auth_status(self, request_id: str):
        """인증 상태 확인 (PC에서 호출)"""
        try:
            notification_key = f"auth_complete:{request_id}"
            
            from zero_trust.repositories.redis_repository import RedisRepository
            redis_repo = RedisRepository()
            notification_data = redis_repo.get(notification_key)
            
            if notification_data:
                # 알림 데이터 반환 후 삭제
                redis_repo.delete(notification_key)
                return json.loads(notification_data)
            
            return jsonify({"status": "pending"})
            
        except Exception as e:
            logger.error(f"인증 상태 확인 실패: {str(e)}", exc_info=True)
            return jsonify({"error": "상태 확인에 실패했습니다"}), 500
