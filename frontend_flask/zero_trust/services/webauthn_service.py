"""
WebAuthn 지문인식 서비스
"""

import base64
import hashlib
import json
import pickle
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, AttestedCredentialData, AuthenticatorData
from fido2 import cbor

from zero_trust.repositories.dynamodb_repository import DynamoDBRepository
from zero_trust.repositories.redis_repository import RedisRepository
import logging
from zero_trust.config.settings import Settings

logger = logging.getLogger(__name__)


class WebAuthnService:
    """WebAuthn 지문인식 서비스"""
    
    def __init__(self):
        # RP (Relying Party) 설정
        rp = PublicKeyCredentialRpEntity(
            id=Settings.WEBAUTHN_RP_ID,
            name=Settings.WEBAUTHN_RP_NAME
        )
        self.server = Fido2Server(rp)
        self.db_repo = DynamoDBRepository()
        self.redis_repo = RedisRepository()
        
    def b64encode(self, v) -> str:
        """Base64 URL 인코딩"""
        if isinstance(v, (bytes, bytearray)):
            return base64.urlsafe_b64encode(v).decode("utf-8").rstrip("=")
        elif isinstance(v, str):
            return v
        else:
            raise TypeError(f"Unsupported type for b64encode: {type(v)}")
    
    def b64decode(self, s: str) -> bytes:
        """Base64 URL 디코딩"""
        padding = "=" * ((4 - len(s) % 4) % 4)
        return base64.urlsafe_b64decode(s + padding)
    
    def generate_auth_qr(self, user_id: str, request_id: str, risk_level: str) -> Dict:
        """인증용 QR코드 생성"""
        try:
            # 고유한 인증 토큰 생성
            auth_token = self._generate_auth_token()
            
            # 모바일 인증 URL 생성
            mobile_auth_url = f"{Settings.BASE_URL}/mobile-auth/{auth_token}"
            
            # QR코드 생성
            import qrcode
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(mobile_auth_url)
            qr.make(fit=True)
            
            # QR코드 이미지 생성 (Base64로 인코딩)
            qr_image = qr.make_image(fill_color="black", back_color="white")
            import io
            img_buffer = io.BytesIO()
            qr_image.save(img_buffer, format='PNG')
            qr_base64 = base64.b64encode(img_buffer.getvalue()).decode()
            
            # Redis에 인증 세션 저장 (15분 만료)
            auth_session = {
                'user_id': user_id,
                'request_id': request_id,
                'risk_level': risk_level,
                'status': 'pending',
                'created_at': datetime.utcnow().isoformat(),
                'expires_at': (datetime.utcnow() + timedelta(minutes=15)).isoformat()
            }
            
            cache_key = f"webauthn_auth:{auth_token}"
            self.redis_repo.set(cache_key, json.dumps(auth_session), ttl=900)  # 15분
            
            logger.info(f"QR코드 생성 완료: user_id={user_id}, request_id={request_id}")
            
            return {
                'qr_code': f"data:image/png;base64,{qr_base64}",
                'auth_token': auth_token,
                'mobile_url': mobile_auth_url,
                'expires_in': 15  # 분
            }
            
        except Exception as e:
            logger.error(f"QR코드 생성 실패: {str(e)}", exc_info=True)
            raise
    
    def register_begin(self, username: str) -> Dict:
        """지문인식 등록 시작"""
        try:
            registration_data, state = self.server.register_begin(
                {
                    "id": username.encode("utf-8"),
                    "name": username,
                    "displayName": username,
                },
                [],
                user_verification="discouraged",
            )
            
            # 세션에 상태 저장
            session_key = f"webauthn_register:{username}"
            self.redis_repo.set(session_key, pickle.dumps(state), ttl=300)  # 5분
            
            publicKey = registration_data["publicKey"].copy()
            publicKey["challenge"] = self.b64encode(publicKey["challenge"])
            publicKey["user"]["id"] = self.b64encode(publicKey["user"]["id"])
            
            return {"publicKey": publicKey}
            
        except Exception as e:
            logger.error(f"지문인식 등록 시작 실패: {str(e)}", exc_info=True)
            raise
    
    def register_complete(self, username: str, attestation_response: Dict) -> bool:
        """지문인식 등록 완료"""
        try:
            # 세션에서 상태 복원
            session_key = f"webauthn_register:{username}"
            state_data = self.redis_repo.get(session_key)
            if not state_data:
                raise ValueError("등록 세션이 만료되었습니다")
            
            state = pickle.loads(state_data)
            
            # 등록 완료 처리
            auth_data = self.server.register_complete(state, attestation_response)
            cred = auth_data.credential_data
            
            # 자격 증명 저장
            cred_id = self.b64encode(cred.credential_id)
            cred_blob = base64.b64encode(pickle.dumps(cred)).decode("utf-8")
            
            # DynamoDB에 저장
            credential_item = {
                "pk": f"USER#{username}",
                "sk": f"CRED#{cred_id}",
                "cred_blob": cred_blob,
                "sign_count": 0,
                "created_at": datetime.utcnow().isoformat() + "Z",
                "last_used": datetime.utcnow().isoformat() + "Z",
            }
            
            self.db_repo.put_item(credential_item, table_name="WebAuthnCreds")
            
            # 세션 정리
            self.redis_repo.delete(session_key)
            
            logger.info(f"지문인식 등록 완료: username={username}, cred_id={cred_id}")
            return True
            
        except Exception as e:
            logger.error(f"지문인식 등록 완료 실패: {str(e)}", exc_info=True)
            raise
    
    def authenticate_begin(self, username: str) -> Dict:
        """지문인식 인증 시작"""
        try:
            user_creds = self._get_credentials_for_begin(username)
            if not user_creds:
                raise ValueError("등록된 지문인식 정보가 없습니다")
            
            auth_data, state = self.server.authenticate_begin(user_creds)
            
            # 세션에 상태 저장
            session_key = f"webauthn_auth:{username}"
            self.redis_repo.set(session_key, pickle.dumps(state), ttl=300)  # 5분
            
            publicKey = auth_data["publicKey"].copy()
            publicKey["challenge"] = self.b64encode(publicKey["challenge"])
            for cred in publicKey.get("allowCredentials", []):
                cred["id"] = self.b64encode(cred.id)
            
            return {"publicKey": publicKey}
            
        except Exception as e:
            logger.error(f"지문인식 인증 시작 실패: {str(e)}", exc_info=True)
            raise
    
    def authenticate_complete(self, username: str, assertion_response: Dict) -> bool:
        """지문인식 인증 완료"""
        try:
            # 세션에서 상태 복원
            session_key = f"webauthn_auth:{username}"
            state_data = self.redis_repo.get(session_key)
            if not state_data:
                raise ValueError("인증 세션이 만료되었습니다")
            
            state = pickle.loads(state_data)
            
            # 인증 완료 처리
            self.server.authenticate_complete(
                state,
                self._get_credentials_for_complete(username),
                assertion_response
            )
            
            # sign_count 업데이트
            auth_data_obj = AuthenticatorData(assertion_response["response"]["authenticatorData"])
            sign_count = auth_data_obj.counter
            
            cred_id = self.b64encode(assertion_response["id"])
            self._update_sign_count(username, cred_id, sign_count)
            
            # 세션 정리
            self.redis_repo.delete(session_key)
            
            logger.info(f"지문인식 인증 완료: username={username}")
            return True
            
        except Exception as e:
            logger.error(f"지문인식 인증 완료 실패: {str(e)}", exc_info=True)
            raise
    
    def _generate_auth_token(self) -> str:
        """인증 토큰 생성"""
        import secrets
        return secrets.token_urlsafe(32)
    
    def _get_credentials_for_begin(self, username: str) -> List[Dict]:
        """인증 시작용 자격 증명 조회"""
        try:
            response = self.db_repo.query(
                KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": f"USER#{username}"},
                table_name="WebAuthnCreds"
            )
            
            items = response.get("Items", [])
            return [
                {"type": "public-key", "id": self.b64decode(item["sk"].replace("CRED#", ""))}
                for item in items
            ]
            
        except Exception as e:
            logger.error(f"자격 증명 조회 실패: {str(e)}")
            return []
    
    def _get_credentials_for_complete(self, username: str) -> List[AttestedCredentialData]:
        """인증 완료용 자격 증명 조회"""
        try:
            response = self.db_repo.query(
                KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": f"USER#{username}"},
                table_name="WebAuthnCreds"
            )
            
            items = response.get("Items", [])
            creds = []
            for item in items:
                cred_blob = base64.b64decode(item["cred_blob"])
                cred_obj = pickle.loads(cred_blob)
                creds.append(cred_obj)
            return creds
            
        except Exception as e:
            logger.error(f"자격 증명 조회 실패: {str(e)}")
            return []
    
    def _update_sign_count(self, username: str, cred_id: str, new_count: int):
        """sign_count 업데이트"""
        try:
            now = datetime.utcnow().isoformat() + "Z"
            self.db_repo.update_item(
                key={"pk": f"USER#{username}", "sk": f"CRED#{cred_id}"},
                update_expression="SET sign_count = :c, last_used = :t",
                expression_attribute_values={
                    ":c": new_count,
                    ":t": now
                },
                table_name="WebAuthnCreds"
            )
        except Exception as e:
            logger.error(f"sign_count 업데이트 실패: {str(e)}")
    
    def get_auth_session(self, auth_token: str) -> Optional[Dict]:
        """인증 세션 조회"""
        try:
            cache_key = f"webauthn_auth:{auth_token}"
            session_data = self.redis_repo.get(cache_key)
            if session_data:
                return json.loads(session_data)
            return None
        except Exception as e:
            logger.error(f"인증 세션 조회 실패: {str(e)}")
            return None
    
    def update_auth_session(self, auth_token: str, updates: Dict):
        """인증 세션 업데이트"""
        try:
            cache_key = f"webauthn_auth:{auth_token}"
            session_data = self.redis_repo.get(cache_key)
            if session_data:
                session = json.loads(session_data)
                session.update(updates)
                self.redis_repo.set(cache_key, json.dumps(session), ttl=900)
        except Exception as e:
            logger.error(f"인증 세션 업데이트 실패: {str(e)}")
