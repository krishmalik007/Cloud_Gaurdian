from app.logger import logger
from app.risk.risk_engine import risk_engine
from app.alerts.alert_engine import alert_engine

from app.correlation.event_store import EventStore

from app.correlation.rules import (
    authentication_rules,
    iam_rules,
    resource_rules,
    data_rules,
    config_rules,
    gcp_rules,
)


class CorrelationEngine:
    """
    Main Correlation Engine.

    Responsibilities:
    1. Receive normalized events.
    2. Store events scoped by (provider, account/project, identity).
    3. Fetch recent scoped events.
    4. Execute provider-appropriate rule modules.
    5. Return generated alerts.
    """

    def __init__(self):
        self.event_store = EventStore(window_minutes=10)

    def process_event(self, normalized_event):
        username = normalized_event.get("username", "UNKNOWN")
        provider = str(normalized_event.get("provider") or "UNKNOWN").upper()

        # Store current event first
        self.event_store.add_event(normalized_event)
        logger.info(f"Stored event for provider={provider}, user={username}")

        # Fetch recent events strictly scoped to (provider, account/project, username)
        recent_events = self.event_store.get_events(username, event=normalized_event)

        alerts = []

        if provider == "GCP":
            # Execute GCP-specific security detection & correlation rules
            alerts.extend(gcp_rules.check(recent_events, normalized_event))
            # Check verified cross-cloud identity linkage only when linked_identity_id is present
            linked_events = self.event_store.get_linked_identity_events(normalized_event)
            if linked_events:
                alerts.extend(authentication_rules.check_multiple_provider_login(linked_events, normalized_event))
        else:
            # Preserve existing AWS / Azure / generic correlation behavior unchanged
            alerts.extend(authentication_rules.check(recent_events, normalized_event))
            linked_events = self.event_store.get_linked_identity_events(normalized_event)
            if linked_events:
                alerts.extend(authentication_rules.check_multiple_provider_login(linked_events, normalized_event))
            alerts.extend(iam_rules.check(recent_events, normalized_event))
            alerts.extend(resource_rules.check(recent_events, normalized_event))
            alerts.extend(data_rules.check(recent_events, normalized_event))
            alerts.extend(config_rules.check(recent_events, normalized_event))

        logger.info(f"Generated {len(alerts)} alerts.")
        return alerts


correlation_engine = CorrelationEngine()
