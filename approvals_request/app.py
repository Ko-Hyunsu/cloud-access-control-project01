import json, os, uuid, datetime, urllib.request
import boto3
from botocore.exceptions import ClientError

def resp(s, d):
    return {
        "statusCode": s,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(d, ensure_ascii=False),
    }

def now_iso():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

TABLE_NAME = os.environ.get("GRANTS_TABLE") or "AccessGrants"
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL")   # ✅ 추가
ddb = boto3.resource("dynamodb")
table = ddb.Table(TABLE_NAME)



ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID")
PRINCIPAL_TYPE = os.environ.get("DEFAULT_PRINCIPAL_TYPE", "user")
PRINCIPAL_NAME = os.environ.get("DEFAULT_PRINCIPAL_NAME", "python")

def build_principal_arn() -> str:
    return f"arn:aws:iam::{ACCOUNT_ID}:{PRINCIPAL_TYPE}/{PRINCIPAL_NAME}"

# ✅ Slack 알림 함수
def send_slack_notification(message: str):
    if not SLACK_WEBHOOK_URL:
        print("[Slack][WARN] Webhook URL 없음")
        return
    data = {"text": message}
    req = urllib.request.Request(
        SLACK_WEBHOOK_URL,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req) as res:
            print("[Slack] Response:", res.status, res.read().decode())
    except Exception as e:
        print("[Slack][ERROR]", e)

def handler(event, context):
    print("[REQ]", json.dumps(event)[:500])
    try:
        body = json.loads(event.get("body") or "{}")
    except Exception:
        return resp(400, {"error": "invalid JSON body"})

    # 요청 정보 파싱
    user_id = body.get("user_id") or body.get("requester")
    reason = body.get("reason", "")  # 사용자가 입력한 텍스트 그대로 사용 (빈 문자열도 허용)
    if not reason:  # 빈 문자열이거나 None인 경우만 기본값 설정
        reason = "사용자 입력 없음"
    requester_name = body.get("requester_name") or ""
    target_account = body.get("target_account") or ""
    
    # TTL 처리 (Zero Trust에서 전달받은 TTL 사용)
    ttl_minutes = body.get("ttl_minutes", 240)  # 기본값 240분 (4시간)
    print(f"[TTL] 받은 TTL: {ttl_minutes}분")

    if not user_id or not target_account:
        return resp(400, {"error": "user_id and target_account are required"})
    
    # ✅ principal_arn 합성
    principal_arn = build_principal_arn()

    # 하나의 UUID를 생성해서 request_id = grant_id
    req_id = uuid.uuid4().hex[:12]
    pk = f"USER#{user_id}"
    t = now_iso()    

    # Request 아이템
    request_item = {
        "pk": pk,
        "sk": f"REQUEST#{req_id}",
        "status": "PENDING",
        "requester_id": user_id,
        "requester_name": requester_name,
        "target_account": target_account,
        "principal_arn": principal_arn,
        "reason": reason,
        "created_at": t,
        "updated_at": t,
    }

    # Grant 아이템
    grant_item = {
        "pk": pk,
        "sk": f"GRANT#{req_id}",
        "status": "PENDING",
        "requester_id": user_id,
        "requester_name": requester_name,
        "target_account": target_account,
        "principal_arn": principal_arn,
        "reason": reason,
        "created_at": t,
        "updated_at": t,
        "ttl_minutes": ttl_minutes,  # TTL 정보 추가
        "zero_trust_session_id": body.get("zero_trust_session_id", ""),  # Zero Trust 세션 ID 추가
        "risk_level": body.get("risk_level", "low"),  # 위험도 추가
        "risk_score": body.get("risk_score", 0),  # 위험 점수 추가
    }

    # DynamoDB 트랜잭션 저장
    try:
        ddb.meta.client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": TABLE_NAME,
                        "Item": request_item,
                        "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)"
                    }
                },
                {
                    "Put": {
                        "TableName": TABLE_NAME,
                        "Item": grant_item,
                        "ConditionExpression": "attribute_not_exists(pk) AND attribute_not_exists(sk)"
                    }
                }
            ]
        )
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code == "TransactionCanceledException":
            return resp(409, {"error": "conflict, retry"})
        return resp(500, {"error": "put failed", "detail": str(e)})

    print("[DDB] PutItem OK", {"pk": pk, "req_id": req_id})

    # ✅ Slack 알림 추가
    send_slack_notification(
        f"🔔 새로운 Access Request 생성\n"
        f"👤 요청자: {requester_name}\n"
        f"🧘‍♂️ 권한요청 계정: {target_account}\n"
        f"🎟 Grant ID: {req_id}\n"
        f"📝 사유: {reason}"
    )

    return resp(200, {
        "ok": True,
        "request_id": req_id,
        "grant_id": req_id,
        "status": "PENDING"
    })
