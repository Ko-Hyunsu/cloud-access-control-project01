import boto3, os, json
from botocore.exceptions import ClientError
from datetime import datetime

iam = boto3.client("iam")
scheduler = boto3.client("scheduler")
ddb = boto3.resource("dynamodb")

TAG_KEY = "AccessAllowed"
TABLE_NAME = os.environ.get("GRANTS_TABLE") or "AccessGrants"
table = ddb.Table(TABLE_NAME)

def now_iso():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

def handler(event, context):
    print("[EVENT]", json.dumps(event))
    ptype = (event.get("principalType") or "user").lower()
    name  = event.get("principal")
    sched = event.get("scheduleName")
    group = event.get("groupName", "default")

    user_id  = event.get("user_id")
    grant_id = event.get("grant_id")
    pk, sk = (f"USER#{user_id}", f"GRANT#{grant_id}") if user_id and grant_id else (None, None)

    # 1) IAM 태그 OFF (없으면 경고만)
    try:
        if ptype == "user":
            iam.tag_user(UserName=name, Tags=[{"Key": TAG_KEY, "Value": "false"}])
        elif ptype == "role":
            iam.tag_role(RoleName=name, Tags=[{"Key": TAG_KEY, "Value": "false"}])
        else:
            print("[WARN] Unknown principalType:", ptype)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "NoSuchEntity":
            print(f"[WARN] Principal {ptype}:{name} not found, skipping tag removal")
        else:
            print("[ERROR] IAM tagging failed:", e)

    # 2) 스케줄 삭제 (항상 시도)
    if sched:
        try:
            scheduler.delete_schedule(Name=sched, GroupName=group)
            print(f"[SCHEDULER] Deleted schedule {sched}")
        except Exception as e:
            print("[SCHEDULER][DELETE][ERROR]", repr(e))

    # 3) DDB 상태 갱신
    if pk and sk:
        # 3-1) termination 맵 보장 (없으면 생성) — 부모/자식 경로 충돌 피하려고 분리
        try:
            table.update_item(
                Key={"pk": pk, "sk": sk},
                UpdateExpression="SET termination = if_not_exists(termination, :empty)",
                ExpressionAttributeValues={":empty": {}}
            )
        except Exception as e:
            print("[DDB][WARN] ensure termination failed (ignored):", e)

        # 3-2) 실제 값 업데이트 (예약어 trigger는 #trig 로 매핑)
        try:
            table.update_item(
                Key={"pk": pk, "sk": sk},
                UpdateExpression=(
                    "SET #s = :expired, "
                    "termination.ended_at = :now, "
                    "termination.#trig = :trigger, "
                    "updated_at = :now"
                ),
                ExpressionAttributeNames={
                    "#s": "status",
                    "#trig": "trigger"
                },
                ExpressionAttributeValues={
                    ":expired": "EXPIRED",
                    ":now": now_iso(),
                    ":trigger": event.get("trigger") or "AUTO_EXPIRE"
                }
            )
            print("[DDB] Marked grant expired", {"pk": pk, "sk": sk})
        except ClientError as e:
            print("[DDB][ERROR] Failed to update status:", e)
    else:
        print("[DDB][WARN] Missing user_id/grant_id in event; skipping status update")

    return {"ok": True, "principal": name, "enabled": False, "deleted_schedule": sched or None}