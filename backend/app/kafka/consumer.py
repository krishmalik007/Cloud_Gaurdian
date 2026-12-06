import json
import threading
from typing import Optional

from confluent_kafka import Consumer, TopicPartition

from app.config import get_settings
from app.logger import logger
from app.services.log_processor import log_processor
from app.storage.persistence_reliability import (
    PermanentPersistenceError,
    quarantine_writer,
)
from app.utils.redaction import redact_sensitive_data

settings = get_settings()


class KafkaConsumerService:
    """
    Kafka Consumer responsible for receiving cloud logs,
    parsing them, and normalizing them before passing them
    to the next stage of the pipeline.
    """

    def __init__(self, quarantine_service=None, retry_backoff_seconds: float = 0.5):
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lifecycle_lock = threading.RLock()
        self._consumer_closed = False
        self._configured = True
        self.consumer = None
        self._quarantine = quarantine_service or quarantine_writer
        self._retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))
        
        if not settings.KAFKA_BOOTSTRAP_SERVERS:
            logger.warning("KAFKA_BOOTSTRAP_SERVERS not configured. Consumer will not start.")
            self._configured = False
            return

        logger.info("Kafka Consumer configured.")

    def _close_consumer_once(self) -> None:
        """Close any owned Kafka consumer handle at most once without concurrent close."""
        with self._lifecycle_lock:
            consumer_obj = self.consumer
            if consumer_obj is None or self._consumer_closed:
                self.consumer = None
                return
            self._consumer_closed = True
            self.consumer = None
        try:
            consumer_obj.close()
            logger.info("Kafka Consumer closed successfully.")
        except Exception as e:
            logger.warning(f"Error closing Kafka Consumer: {e}")

    def start(self) -> None:
        """Start consumer background thread."""
        with self._lifecycle_lock:
            if not self._configured:
                return
            if self._thread is not None and self._thread.is_alive():
                return
            if self.consumer is not None:
                self._close_consumer_once()

            try:
                self._consumer_closed = False
                self.consumer = Consumer(
                    {
                        "bootstrap.servers": settings.KAFKA_BOOTSTRAP_SERVERS,
                        "group.id": "cloudguardian-consumer-group",
                        "auto.offset.reset": "earliest",
                        "enable.auto.commit": False,
                    }
                )
                self.consumer.subscribe([settings.KAFKA_TOPIC])
                logger.info("Kafka Consumer initialized successfully.")
                logger.info(f"Subscribed to topic: {settings.KAFKA_TOPIC}")
            except Exception as e:
                logger.error(f"Failed to create Kafka consumer: {e}")
                self._close_consumer_once()
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self.consume_logs,
                name="KafkaConsumerThread",
                daemon=True,
            )
            self._thread.start()
            logger.info("Kafka consumer started (background thread).")

    def stop(self, join_timeout: float = 10.0) -> None:
        """Stop consumer gracefully after joining the owning consumer thread."""
        with self._lifecycle_lock:
            thread = self._thread
            self._stop_event.set()
            if thread is None:
                self._close_consumer_once()
                return

        if thread.is_alive():
            logger.info("Kafka consumer stopping...")
            thread.join(timeout=join_timeout)

        if thread.is_alive():
            logger.warning(
                "Kafka consumer thread did not terminate within join timeout; "
                "deferring consumer close to avoid concurrent native handle destruction."
            )
            return

        with self._lifecycle_lock:
            if self._thread is thread:
                self._thread = None
        self._close_consumer_once()

    def _rewind_failed_offset(self, message) -> None:
        """
        Seek the consumer partition back to the failed message offset and pause
        briefly so subsequent offsets in the same partition are never committed
        past an earlier failed offset.
        """
        try:
            topic_name = message.topic()
            part_id = message.partition()
            failed_offset = message.offset()
            if (
                self.consumer is not None
                and hasattr(self.consumer, "seek")
                and isinstance(topic_name, str)
                and isinstance(part_id, int)
                and isinstance(failed_offset, int)
            ):
                self.consumer.seek(TopicPartition(topic_name, part_id, failed_offset))
        except Exception as seek_err:
            logger.debug(f"Could not rewind consumer offset: {seek_err}")

        if self._retry_backoff_seconds > 0:
            self._stop_event.wait(timeout=self._retry_backoff_seconds)

    def consume_logs(self):

        logger.info("Waiting for incoming cloud logs...")

        try:
            while not self._stop_event.is_set():
                consumer_obj = self.consumer
                if consumer_obj is None:
                    break
                message = consumer_obj.poll(timeout=1.0)

                if message is None:
                    continue

                if message.error():
                    logger.error(f"Consumer Error: {message.error()}")
                    continue

                try:
                    logger.info(
                        f"Kafka message received from topic '{message.topic()}' "
                        f"[partition {message.partition()}] offset {message.offset()}."
                    )

                    # Step 1: Decode Kafka message
                    log_data = json.loads(message.value().decode("utf-8"))

                    # Log a sanitized copy — credentials are never printed
                    logger.info(f"Received Log: {redact_sensitive_data(log_data)}")

                    # Step 2: Route to LogProcessor
                    log_processor.process_log(log_data)

                    # Step 3: Explicitly commit the message offset after successful processing
                    consumer_obj.commit(message)
                    logger.info(
                        f"Kafka offset {message.offset()} committed successfully after log processing."
                    )

                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON received: {e}")
                    # Cannot retry invalid JSON, so commit to skip
                    consumer_obj.commit(message)
                    logger.info(
                        f"Kafka offset {message.offset()} committed (skipped malformed message)."
                    )

                except PermanentPersistenceError as perm_err:
                    logger.error(
                        f"Permanent persistence failure at offset {message.offset()}: {perm_err}. "
                        "Attempting durable local quarantine before committing."
                    )
                    try:
                        raw_val = json.loads(message.value().decode("utf-8"))
                    except Exception:
                        raw_val = message.value().decode("utf-8", errors="replace")
                    try:
                        event_id = raw_val.get("event_id") if isinstance(raw_val, dict) else None
                        self._quarantine.quarantine(
                            raw_record=raw_val,
                            error=perm_err,
                            topic=str(message.topic()),
                            partition=int(message.partition()),
                            offset=int(message.offset()),
                            event_id=event_id,
                        )
                        consumer_obj.commit(message)
                        logger.warning(
                            f"Kafka offset {message.offset()} committed ONLY after durable local quarantine."
                        )
                    except Exception as q_err:
                        logger.error(
                            f"Durable quarantine failed at offset {message.offset()}: {q_err}. "
                            "Offset NOT committed; rewinding partition cursor."
                        )
                        self._rewind_failed_offset(message)

                except Exception as e:
                    logger.error(
                        f"Error processing log at offset {message.offset()}: {e}. Offset NOT committed."
                    )
                    # Seek back to the failed offset so later offsets in the same partition
                    # cannot be committed past an uncommitted failure.
                    self._rewind_failed_offset(message)

        except KeyboardInterrupt:
            logger.info("Kafka Consumer stopped by user.")

        finally:
            self._close_consumer_once()


kafka_consumer = KafkaConsumerService()