import os, json, datetime, boto3
from botocore.exceptions import ClientError

TABLE_NAME = os.environ["TABLE_NAME"]
ALERT_SNS_ARN = os.environ.get("ALERT_SNS_ARN")
SLACK_WEBHOOK_SECRET_NAME = os.environ.get("SLACK_WEBHOOK_SECRET_NAME")
SCHEDULE_GROUP = os.environ.get("SCHEDULE_GROUP_NAME", "default")  # ✅ 스케줄러 그룹
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL")

dynamodb = boto3.resource("dynamodb")
events = boto3.client("events")
sns = boto3.client("sns")
secrets = boto3.client("secretsmanager")
iam = boto3.client("iam")
scheduler = boto3.client("scheduler")  # ✅ Scheduler 클라이언트

def iso_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

def parse_iso(ts):
    return datetime.datetime.fromisoformat(ts.replace("Z",""))

def get_slack_webhook():
    return SLACK_WEBHOOK_URL

def principal_exists(entity_type: str, name: str) -> bool:
    try:
        if entity_type == "user":
            iam.get_user(UserName=name)
        else:
            iam.get_role(RoleName=name)
        return True
    except iam.exceptions.NoSuchEntityException:
        return False
    except ClientError as e:
        print(f"[WARN] principal_exists check failed: {e}")
        return False

def resolve_principal(from_body_type, from_body_name, from_item):
    p = from_item.get("principal", {}) if isinstance(from_item.get("principal", {}), dict) else {}
    t = p.get("type") or from_body_type
    n = p.get("name") or from_body_name
    return t, n

def set_access_tag(entity_type, name, enabled: bool):
    tag_key = "AccessAllowed"
    tag = {"Key": tag_key, "Value": "true" if enabled else "false"}
    try:
        if entity_type == "user":
            iam.tag_user(UserName=name, Tags=[tag])
        else:
            iam.tag_role(RoleName=name, Tags=[tag])
        return True
    except ClientError as e:
        print(f"[ERROR] set_access_tag failed: {e}")
        return False

# ---------- 스케줄 삭제 로직 ----------
def delete_schedule_scheduler(schedule_name, group_name=None):
    grp = group_name or SCHEDULE_GROUP or "default"
    try:
        scheduler.delete_schedule(Name=schedule_name, GroupName=grp)
        return True
    except scheduler.exceptions.ResourceNotFoundException:
        return True
    except ClientError as e:
        print(f"[ERROR] scheduler.delete_schedule failed: {e}")
        return False

def delete_schedule_events_rule(rule_name):
    try:
        targets = events.list_targets_by_rule(Rule=rule_name).get("Targets", [])
        if targets:
            ids = [t["Id"] for t in targets]
            events.remove_targets(Rule=rule_name, Ids=ids, Force=True)
        events.delete_rule(Name=rule_name, Force=True)
        return True
    except events.exceptions.ResourceNotFoundException:
        return True
    except ClientError as e:
        print(f"[ERROR] events delete failed: {e}")
        return False

def delete_schedule_any(schedule_name, schedule_group=None):
    ok1 = delete_schedule_scheduler(schedule_name, schedule_group)
    if ok1:
        return True
    return delete_schedule_events_rule(schedule_name)

# ---------- Slack/SNS 알림 ----------
def notify_slack(subject, message, slack_webhook=None):
    if ALERT_SNS_ARN:
        try:
            sns.publish(TopicArn=ALERT_SNS_ARN, Subject=subject, Message=message)
        except ClientError as e:
            print(f"[WARN] SNS publish failed: {e}")
    if slack_webhook:
        import urllib.request
        req = urllib.request.Request(
            slack_webhook,
            data=json.dumps({"text": f"*{subject}*\n{message}"}).encode("utf-8"),
            headers={"Content-Type":"application/json"})
        try:
            urllib.request.urlopen(req, timeout=3)
        except Exception as e:
            print(f"[WARN] Slack notify failed: {e}")

# ---------- Lambda Handler ----------
def lambda_handler(event, context):
    """
    기대 입력(JSON):
    {
      "grant_id": "g-456",
      "principal_type": "user" | "role",
      "principal_name": "alice" | "AppRoleA",
      "terminated_by": "user" | "system"
    }
    """
    print("EVENT:", json.dumps(event))

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return {"statusCode": 400, "body": json.dumps({"error":"invalid json"})}

    # ✅ user_id 추출
    claims = event.get("requestContext", {}).get("authorizer", {}).get("claims", {})
    user_id = (
        body.get("user_id")
        or claims.get("sub")
        or claims.get("cognito:username")
        or claims.get("email")
    )

    grant_id = body.get("grant_id")
    body_principal_type = body.get("principal_type")
    body_principal_name = body.get("principal_name")
    terminated_by = body.get("terminated_by")
    if not terminated_by:
        terminated_by = "user"   # 안전하게 fallback

    if not (user_id and grant_id):
        return {"statusCode": 400, "body": json.dumps({"error":"missing user_id or grant_id"})}

    table = dynamodb.Table(TABLE_NAME)

    # 🔎 grant_id 로 아이템 검색 (scan 사용)
    print(f"[DEBUG] grant_id로 검색 시작: {grant_id}")
    resp = table.scan(
        FilterExpression="sk = :sk",
        ExpressionAttributeValues={":sk": f"GRANT#{grant_id}"}
    )
    items = resp.get("Items", [])
    print(f"[DEBUG] scan 결과: {len(items)}개 아이템 발견")
    for item in items:
        print(f"[DEBUG] 발견된 아이템: pk={item.get('pk')}, sk={item.get('sk')}, status={item.get('status')}")
    
    if not items:
        return {"statusCode": 404, "body": json.dumps({"error":"grant not found"})}

    item = items[0]
    requester_id = item.get("requester_id")
    if not requester_id:
        return {"statusCode": 500, "body": json.dumps({"error":"missing requester_id in item"})}

    # ✅ 요청자 기준 pk로 최종 키 구성
    key = {"pk": f"USER#{requester_id}", "sk": f"GRANT#{grant_id}"}

    principal_type, principal_name = resolve_principal(body_principal_type, body_principal_name, item)
    if not (principal_type and principal_name):
        return {"statusCode": 400, "body": json.dumps({"error":"missing principal"})}

    status = (item.get("status", "active") or "").lower()
    expires_at = item.get("activation",{}).get("expires_at")
    risk_level = item.get("risk_level","low")
    schedule_name = item.get("activation",{}).get("schedule_name")
    schedule_group = item.get("activation",{}).get("schedule_group")

    now = datetime.datetime.utcnow()
    still_active = False
    if expires_at:
        try:
            still_active = now < parse_iso(expires_at)
        except Exception:
            still_active = False

    if status in ("terminated","expired") or not still_active:
        return {"statusCode": 204, "body": ""}

    if not principal_exists(principal_type, principal_name):
        print(f"[ERROR] principal not found: {principal_type}:{principal_name}")
        tag_ok = False
    else:
        tag_ok = set_access_tag(principal_type, principal_name, enabled=False)

    sched_ok = True
    if schedule_name:
        sched_ok = delete_schedule_any(schedule_name, schedule_group)

    now_iso_str = iso_now()
    try:
        table.update_item(
            Key=key,
            UpdateExpression="SET #s=:s, activation.expires_at=:exp, activation.terminated_at=:t, activation.terminated_by=:by",
            ExpressionAttributeNames={"#s":"status"},
            ExpressionAttributeValues={
                ":s":"terminated",
                ":exp": now_iso_str,
                ":t": now_iso_str,
                ":by": terminated_by
            }
        )
    except ClientError as e:
        print(f"[ERROR] DynamoDB update failed: {e}")
        return {"statusCode": 500, "body": json.dumps({"error":"db update failed"})}

    # ✅ risk_level 상관없이 항상 Slack 알림
    requester_name = item.get("requester_name", user_id)
    slack_webhook = get_slack_webhook()
    subject = "⚠️ Access Request 조기 종료됨"
    message = (
        f"👤 요청자={requester_name}\n"
        f"🧘‍♂️ 계정={principal_name}\n"
        f"🎟 Grant ID={grant_id}\n"
        f"⏰ 종료시각={now_iso_str}\n"
        f"📝 종료사유={terminated_by}"
    )
    notify_slack(subject, message, slack_webhook)

    ok = tag_ok and sched_ok
    return {
        "statusCode": 200 if ok else 207,
        "body": json.dumps({
            "message":"terminated",
            "tag_ok": tag_ok,
            "schedule_ok": sched_ok,
            "risk_level": risk_level,
            "terminated_at": now_iso_str
        })
    }
