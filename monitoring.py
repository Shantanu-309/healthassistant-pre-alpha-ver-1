"""Logging and error monitoring.

Locally, logs go to the terminal. On Azure, set APPLICATIONINSIGHTS_CONNECTION_STRING (from the Application
Insights resource) and every error, slow request and AI failure also shows up in the Azure portal.
"""
import logging
import os

log = logging.getLogger("healthassistant")


def setup():
    """Call once, before the Flask app is created, so requests are traced from the start."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    connection = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
    if not connection:
        return
    try:
        from azure.monitor.opentelemetry import configure_azure_monitor
    except ImportError:
        log.warning("APPLICATIONINSIGHTS_CONNECTION_STRING is set, but azure-monitor-opentelemetry is not installed.")
        return
    # Only this app's own loggers are exported, so request bodies (health data) never leave via library logs.
    configure_azure_monitor(connection_string=connection, logger_name="healthassistant")
    log.info("Application Insights monitoring is on.")
