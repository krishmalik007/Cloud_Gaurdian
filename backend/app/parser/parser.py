from app.logger import logger


class LogParser:
    """
    Parses raw cloud logs into a common intermediate format.

    Handles AWS CloudTrail events, EventBridge envelopes, and GCP Cloud Audit Logs.
    """

    def parse(self, log_data: dict) -> dict:
        if not isinstance(log_data, dict):
            raise ValueError("Log must be a dictionary.")

        provider = str(log_data.get("provider", "Unknown"))
        provider_upper = provider.upper()

        if provider_upper == "GCP" or "protoPayload" in log_data:
            proto = log_data.get("protoPayload") if isinstance(log_data.get("protoPayload"), dict) else {}
            auth_info = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
            req_meta = proto.get("requestMetadata") if isinstance(proto.get("requestMetadata"), dict) else {}
            resource = log_data.get("resource") if isinstance(log_data.get("resource"), dict) else {}
            labels = resource.get("labels") if isinstance(resource.get("labels"), dict) else {}

            username = (
                auth_info.get("principalEmail")
                or auth_info.get("principalSubject")
                or log_data.get("username")
            )
            region = (
                labels.get("location")
                or labels.get("region")
                or labels.get("zone")
                or log_data.get("resourceLocation")
                or log_data.get("location")
                or log_data.get("region")
            )
            parsed_log = {
                "provider": provider_upper if provider_upper != "UNKNOWN" else "GCP",
                "username": username,
                "event_name": proto.get("methodName") or log_data.get("methodName") or log_data.get("eventName"),
                "source_ip": req_meta.get("callerIp") or log_data.get("source_ip"),
                "event_time": log_data.get("timestamp") or log_data.get("receiveTimestamp"),
                "region": region,
                "raw_log": log_data,
            }
            logger.info(
                f"Parsed Log: {parsed_log.get('event_name')} | "
                f"Provider: {parsed_log['provider']} | Region: {region}"
            )
            return parsed_log

        # AWS CloudTrail / flat format
        user_identity = log_data.get("userIdentity", {})
        if isinstance(user_identity, dict):
            username = (
                user_identity.get("userName")
                or user_identity.get("principalId")
            )
        else:
            username = None
        username = username or log_data.get("username")

        detail = log_data.get("detail", {}) if isinstance(log_data.get("detail"), dict) else {}
        region = (
            log_data.get("awsRegion")
            or log_data.get("aws_region")
            or log_data.get("region")
            or detail.get("awsRegion")
            or detail.get("aws_region")
            or detail.get("region")
            or log_data.get("eventbridge_region")
        )

        parsed_log = {
            "provider": provider,
            "username": username,
            "event_name": log_data.get("eventName"),
            "source_ip": log_data.get("sourceIPAddress"),
            "event_time": log_data.get("eventTime"),
            "region": region,
            "raw_log": log_data,
        }

        logger.info(
            f"Parsed Log: {parsed_log.get('event_name')} | "
            f"Provider: {provider} | Region: {region}"
        )

        return parsed_log


log_parser = LogParser()
