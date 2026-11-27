"""Narrow, explicit JSON contracts; native EVTX/PCAP decoding is not implied."""
def windows_security(record):
    system, data = record["System"], record["EventData"]
    event_id = int(system["EventID"])
    if event_id not in {4624, 4625}:
        raise ValueError("Only Windows Security 4624/4625 JSON exports are supported")
    return {"event_id": str(system["EventRecordID"]), "timestamp": system["TimeCreated"]["SystemTime"],
            "source": "windows-security:" + system["Computer"], "event_type": "authentication", "user": data["TargetUserName"],
            "source_ip": data["IpAddress"], "asset_id": system["Computer"], "action": "login_success" if event_id == 4624 else "login_failed",
            "session_id": data.get("TargetLogonId"), "metadata": {"windows_event_id": event_id, "logon_type": data.get("LogonType")}}


def cloudtrail_console(record):
    if record["eventName"] != "ConsoleLogin" or record["eventSource"] != "signin.amazonaws.com":
        raise ValueError("Only CloudTrail ConsoleLogin is supported")
    outcome = record["responseElements"]["ConsoleLogin"]
    if outcome not in {"Success", "Failure"}:
        raise ValueError("Unknown login outcome")
    return {"event_id": record["eventID"], "timestamp": record["eventTime"], "source": "aws-cloudtrail",
            "event_type": "authentication", "user": record["userIdentity"]["arn"], "source_ip": record["sourceIPAddress"],
            "asset_id": record["recipientAccountId"], "action": "login_success" if outcome == "Success" else "login_failed",
            "metadata": {"mfa_claim": record.get("additionalEventData", {}).get("MFAUsed"), "region": record.get("awsRegion")}}


ADAPTERS = {"windows-security": windows_security, "cloudtrail-console": cloudtrail_console}
