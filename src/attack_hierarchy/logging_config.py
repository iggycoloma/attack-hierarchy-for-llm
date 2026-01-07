"""Structured logging configuration for attack_hierarchy.

This module provides unified logging that supports both text and JSON output formats,
enabling consistent log output across the entire library.
"""

import json
import logging
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from attack_hierarchy.cli import RunMetrics


class JsonFormatter(logging.Formatter):
    """JSON log formatter for structured logging."""

    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_data = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Add structured data if present
        if hasattr(record, "structured_data"):
            log_data["data"] = record.structured_data

        return json.dumps(log_data)


class StructuredLogger:
    """Logger that supports both text and JSON output formats.

    This logger provides a consistent interface for logging with optional
    structured data. In JSON mode, additional kwargs are included in the
    output as structured data.

    Example:
        logger = StructuredLogger("myapp", log_format="json")
        logger.info("Processing complete", items=42, duration_ms=150)
    """

    def __init__(self, name: str, log_format: str = "text", level: int = logging.INFO) -> None:
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        self.logger.propagate = False  # Prevent duplicate logs from root logger
        self.log_format = log_format
        self._setup_handler()

    def _setup_handler(self) -> None:
        """Configure the appropriate handler based on format."""
        # Only configure if not already set up (prevents issues with multiple instantiations)
        if self.logger.handlers:
            return

        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(self.logger.level)

        if self.log_format == "json":
            handler.setFormatter(JsonFormatter())
        else:
            handler.setFormatter(
                logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
            )

        self.logger.addHandler(handler)

    def info(self, message: str, **kwargs: Any) -> None:
        """Log info message with optional structured data."""
        self._log(logging.INFO, message, kwargs)

    def warning(self, message: str, **kwargs: Any) -> None:
        """Log warning message with optional structured data."""
        self._log(logging.WARNING, message, kwargs)

    def error(self, message: str, **kwargs: Any) -> None:
        """Log error message with optional structured data."""
        self._log(logging.ERROR, message, kwargs)

    def debug(self, message: str, **kwargs: Any) -> None:
        """Log debug message with optional structured data."""
        self._log(logging.DEBUG, message, kwargs)

    def _log(self, level: int, message: str, extra: dict[str, Any]) -> None:
        """Internal logging with structured data support."""
        if self.log_format == "json" and extra:
            self.logger.log(level, message, extra={"structured_data": extra})
        else:
            if extra:
                message = f"{message} | {extra}"
            self.logger.log(level, message)

    def metrics(self, metrics: "RunMetrics") -> None:
        """Emit metrics as a structured log entry."""
        if self.log_format == "json":
            self.logger.info("run_metrics", extra={"structured_data": asdict(metrics)})
        else:
            self.logger.info(f"Metrics: {asdict(metrics)}")


class _LoggerRegistry:
    """Internal registry for managing the default logger instance."""

    def __init__(self) -> None:
        self._default_logger: StructuredLogger | None = None

    def get_default(self) -> StructuredLogger:
        """Get the default logger, creating one if necessary."""
        if self._default_logger is None:
            self._default_logger = StructuredLogger("attack_hierarchy", log_format="text")
        return self._default_logger

    def configure(self, log_format: str = "text", level: int = logging.INFO) -> StructuredLogger:
        """Configure the default logger."""
        self._default_logger = StructuredLogger(
            "attack_hierarchy", log_format=log_format, level=level
        )
        return self._default_logger


# Module-level registry instance
_registry = _LoggerRegistry()


def get_logger(
    name: str | None = None, log_format: str = "text", level: int = logging.INFO
) -> StructuredLogger:
    """Create a new StructuredLogger instance.

    Args:
        name: Logger name. If None, uses "attack_hierarchy".
        log_format: Output format ("text" or "json").
        level: Logging level.

    Returns:
        A new StructuredLogger instance.
    """
    return StructuredLogger(name or "attack_hierarchy", log_format=log_format, level=level)


def get_default_logger() -> StructuredLogger:
    """Get the default logger, creating one if necessary.

    Returns a logger with text format at INFO level by default.
    Use configure_logging() to change the default.

    Returns:
        The default StructuredLogger instance.
    """
    return _registry.get_default()


def configure_logging(
    log_format: str = "text", level: int = logging.INFO
) -> StructuredLogger:
    """Configure the default logger for all modules.

    This should be called early in application startup to ensure
    consistent logging across all modules.

    Args:
        log_format: Output format ("text" or "json").
        level: Logging level.

    Returns:
        The configured default logger.
    """
    return _registry.configure(log_format=log_format, level=level)
