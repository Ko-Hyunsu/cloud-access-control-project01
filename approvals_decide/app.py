import json, os, boto3, re, math, urllib.request
from botocore.exceptions import ClientError
from datetime import datetime, timedelta, timezone

def resp(s, d):
    return {
        "statusCode": s,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(d, ensure_ascii=False),
    }

lambda_client = boto3.client("lambda")
scheduler = boto3.client("scheduler")
ddb = boto3.resource("dynamodb")
iam = boto3.client("iam")

TOGGLE_FN = os.getenv("TOGGLE_FN", "AccessToggle")
REVOKE_FN = os.getenv("REVOKE_FN", "AccessRevoke")
SCHEDULER_ROLE_ARN = os.getenv("SCHEDULER_ROLE_ARN")
TABLE_NAME = os.getenv("GRANTS_TABLE") or "AccessGrants"
SCHEDULE_GROUP = os.getenv("SCHEDULE_GROUP_NAME", "default")
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL")

table = ddb.Table(TABLE_NAME)
ACCOUNT_ID = os.environ.get("AWS_ACCOUNT_ID", "981019652837")  # 기본값 추가
PRINCIPAL_TYPE = os.environ.get("DEFAULT_PRINCIPAL_TYPE", "user")

# ✅ Slack 알림 함수 (urllib.request 사용)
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

def _lambda_arn(fn):
    try:
        return lambda_client.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    except Exception as e:
        print(f"[ERROR] Lambda ARN 조회 실패: {fn}, {e}")
        raise

def _principal_exists(ptype: str, pname: str) -> bool:
    try:
        if ptype == "user":
            iam.get_user(UserName=pname)
        else:
            iam.get_role(RoleName=pname)
        return True
    except iam.exceptions.NoSuchEntityException:
        return False
    except ClientError as e:
        print("[IAM][WARN] principal check failed:", e)
        return False
    except Exception as e:
        print(f"[IAM][ERROR] principal check exception: {e}")
        return False

def _toggle_enable(principal_type, principal_name):
    payload = {"principalType": principal_type, "principal": principal_name, "action": "enable"}
    try:
        response = lambda_client.invoke(
            FunctionName=TOGGLE_FN,
            InvocationType="RequestResponse",  # 동기 호출로 변경
            Payload=json.dumps(payload).encode()
        )
        result = json.loads(response['Payload'].read().decode())
        print(f"[TOGGLE] IAM 태그 업데이트 결과: {result}")
        if not result.get('ok'):
            print(f"[TOGGLE] IAM 태그 업데이트 실패: {result.get('error')}")
            return False
        return True
    except Exception as e:
        print(f"[TOGGLE] IAM 태그 업데이트 오류: {e}")
        return False

def _schedule_revoke(principal_type, principal_name, minutes, schedule_name, user_id, grant_id):
    try:
        dt_utc = datetime.utcnow().replace(microsecond=0)
        at_time = (dt_utc + timedelta(minutes=int(minutes))).strftime("%Y-%m-%dT%H:%M:%S")
        
        if not SCHEDULER_ROLE_ARN:
            print("[ERROR] SCHEDULER_ROLE_ARN이 설정되지 않음")
            raise Exception("SCHEDULER_ROLE_ARN not configured")
            
        scheduler.create_schedule(
            Name=schedule_name,
            GroupName=SCHEDULE_GROUP,
            ScheduleExpression=f"at({at_time})",
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={
                "Arn": _lambda_arn(REVOKE_FN),
                "RoleArn": SCHEDULER_ROLE_ARN,
                "Input": json.dumps({
                    "principalType": principal_type,
                    "principal": principal_name,
                    "scheduleName": schedule_name,
                    "groupName": SCHEDULE_GROUP,
                    "user_id": user_id,
                    "grant_id": grant_id,
                    "trigger": "AUTO_EXPIRE"
                })
            },
        )
        return schedule_name
    except Exception as e:
        print(f"[SCHEDULER][ERROR] 스케줄 생성 실패: {e}")
        raise

def handler(event, context):
    print("[REQ]", json.dumps(event)[:500])
    try:
        body = json.loads(event.get("body") or "{}")
    except Exception as e:
        print(f"[ERROR] JSON 파싱 실패: {e}")
        return resp(400, {"error": "invalid JSON body"})

    approver = body.get("approver_id") or body.get("decided_by") or "system"
    decision = (body.get("decision") or "").upper()

    user_id = body.get("user_id")
    grant_id = body.get("grant_id") or body.get("request_id")
    
    # 필수 필드 검증
    if not user_id or not grant_id or decision not in {"APPROVE", "DENY"}:
        return resp(400, {"error": "user_id, grant_id, decision(APPROVE|DENY) are required"})

    # DynamoDB에서 ttl_minutes 값을 가져와서 사용
    try:
        grant_item = table.get_item(Key={"pk": f"USER#{user_id}", "sk": f"GRANT#{grant_id}"})
        if grant_item.get('Item') and 'ttl_minutes' in grant_item['Item']:
            duration = int(grant_item['Item']['ttl_minutes']) * 60  # 분을 초로 변환
            print(f"[TTL] DynamoDB에서 가져온 TTL: {grant_item['Item']['ttl_minutes']}분 ({duration}초)")
        else:
            duration = int(body.get("duration_sec") or body.get("minutes") or 1800)
            print(f"[TTL] 기본값 사용: {duration}초")
    except Exception as e:
        print(f"[TTL] TTL 조회 실패: {e}")
        duration = int(body.get("duration_sec") or body.get("minutes") or 1800)
    
    requester_name = body.get("requester_name")
    target_account = body.get("target_account")
    comment = body.get("comment", "")

    decided_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    pk = f"USER#{user_id}"
    grant_sk = f"GRANT#{grant_id}"
    request_sk = f"REQUEST#{grant_id}"

    # === 1) DynamoDB 상태 업데이트 ===
    try:
        ddb.meta.client.transact_write_items(
            TransactItems=[
                {
                    "Update": {
                        "TableName": TABLE_NAME,
                        "Key": {"pk": pk, "sk": grant_sk},
                        "ConditionExpression": "#s = :prev",
                        "UpdateExpression": "SET #s=:s, approver_id=:by, updated_at=:at"
                                            + (", termination=:t" if decision == "DENY" else ""),
                        "ExpressionAttributeNames": {"#s": "status"},
                        "ExpressionAttributeValues": {
                            ":s": "APPROVED" if decision == "APPROVE" else "DENIED",
                            ":by": approver,
                            ":at": decided_at,
                            ":prev": "PENDING",
                            **({":t": {"ended_at": decided_at, "trigger": "DENY"}} if decision == "DENY" else {})
                        },
                    }
                },
                {
                    "Update": {
                        "TableName": TABLE_NAME,
                        "Key": {"pk": pk, "sk": request_sk},
                        "UpdateExpression": "SET #s=:s, approver_id=:by, updated_at=:at, reason=:r",
                        "ExpressionAttributeNames": {"#s": "status"},
                        "ExpressionAttributeValues": {
                            ":s": "APPROVED" if decision == "APPROVE" else "DENIED",
                            ":by": approver,
                            ":at": decided_at,
                            ":r": comment or ("Admin Denied" if decision == "DENY" else ""),
                        },
                    }
                },
            ]
        )
        print("[DDB] Request+Grant 상태 업데이트 완료")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code == "TransactionCanceledException":
            return resp(409, {"error": "state conflict or not found (must be PENDING)"})
        print(f"[DDB][ERROR] 트랜잭션 실패: {e}")
        return resp(500, {"error": "ddb transaction failed", "code": code})

    # === 2) DENY 처리 ===
    if decision == "DENY":
        reason_text = comment if comment else "Admin Denied"  # 기본값 지정
        send_slack_notification(
            f"❌ Access Request DENIED\nUser: {requester_name}\nAccount: {target_account}\nGrant ID: {grant_id}\nReason: {reason_text}"
        )
        return resp(200, {
            "ok": True,
            "message": "Request denied",
            "user_id": user_id,
            "grant_id": grant_id,
            "terminated_at": decided_at,
            "trigger": "DENIED"
        })

    # === 3) APPROVE 처리 ===
    if not target_account:
        return resp(400, {"error": "target_account is required for APPROVE"})

    ptype = PRINCIPAL_TYPE
    pname = target_account

    if not _principal_exists(ptype, pname):
        return resp(400, {"error": f"principal not found: {ptype}:{pname}"})

    # IAM 태그 업데이트
    print(f"[DEBUG] IAM 태그 업데이트 시작: {ptype}:{pname}")
    try:
        toggle_success = _toggle_enable(ptype, pname)
        print(f"[DEBUG] IAM 태그 업데이트 결과: {toggle_success}")
        if not toggle_success:
            print(f"[WARN] IAM 태그 업데이트 실패: {ptype}:{pname}")
            # 태그 업데이트 실패해도 계속 진행 (선택사항)
    except Exception as e:
        print(f"[ERROR] IAM 태그 업데이트 중 예외 발생: {e}")
        toggle_success = False

    minutes_int = max(1, math.ceil(duration / 60))
    safe_pname = re.sub(r"[^A-Za-z0-9._-]", "-", pname)
    
    try:
        schedule_name = _schedule_revoke(
            ptype, pname, minutes_int,
            f"revoke-{ptype}-{safe_pname}-{int(datetime.now(timezone.utc).timestamp())}",
            user_id, grant_id
        )
    except Exception as e:
        print(f"[ERROR] 스케줄 생성 실패: {e}")
        return resp(500, {"error": "Failed to create revocation schedule", "details": str(e)})

    activated_at = datetime.utcnow().replace(microsecond=0)
    expires_at = activated_at + timedelta(seconds=duration)

    try:
        table.update_item(
            Key={"pk": pk, "sk": grant_sk},
            ConditionExpression="#s = :expected",
            UpdateExpression="SET #s=:next, activation=:a, updated_at=:now, principal=:p",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":expected": "APPROVED",
                ":next": "ACTIVE",
                ":now": datetime.utcnow().replace(microsecond=0).isoformat()+"Z",
                ":p": {"type": ptype, "name": pname},
                ":a": {
                    "activated_at": activated_at.isoformat()+"Z",
                    "expires_at": expires_at.isoformat()+"Z",
                    "schedule_group": SCHEDULE_GROUP,
                    "schedule_name": schedule_name,
                }
            },
        )
    except ClientError as e:
        print("[DDB][ERROR] activate:", e)
        return resp(500, {"error": "activate write failed"})

    send_slack_notification(
        f"✅ Access Request APPROVED\nUser: {requester_name}\nAccount: {target_account}\nGrant ID: {grant_id}\nExpires: {expires_at.isoformat()}"
    )

    response_data = {
        "ok": True,
        "user_id": user_id,
        "grant_id": grant_id,
        "decision": decision,
        "requester_name": requester_name,
        "target_account": target_account,
        "enabled": True,
        "expires_at": expires_at.isoformat()+"Z",
        "schedule_name": schedule_name,
    }
    
    return resp(200, response_data)
