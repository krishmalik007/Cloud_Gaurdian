from fastapi import APIRouter
from app.kafka.producer import kafka_producer
from app.services.opensearch_service import opensearch_service
from app.services.gcp_logging_service import gcp_logging_collector
from app.config import get_settings

settings = get_settings()

router = APIRouter(
    prefix="/health",
    tags=["Health"]
)


@router.get("/")
async def health_check():

    opensearch_status = (
        "connected"
        if opensearch_service.ping()
        else "disconnected"
    )
    kafka_status = (
        "connected"
        if kafka_producer.is_connected(timeout=1.0)
        else "disconnected"
    )
    gcp_stats = gcp_logging_collector.get_stats()
    ckpt_storage = gcp_stats.get("checkpoint_storage") or {}

    return {
        "status": "healthy" if opensearch_status == "connected" else "degraded",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "opensearch": opensearch_status,
        "kafka": kafka_status,
        "collectors": {
            "aws_sqs_enabled": bool(getattr(settings, "AWS_SQS_ENABLED", True) and settings.AWS_SQS_QUEUE_URL),
            "aws_s3_enabled": bool(settings.CLOUDTRAIL_S3_INGESTION_ENABLED),
            "gcp_enabled": bool(settings.GCP_ENABLED),
            "gcp_status": gcp_stats.get("status", "DISABLED"),
            "gcp_checkpoint_mode": ckpt_storage.get("mode", "unknown"),
        },
    }