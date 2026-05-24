"""Three additional vulnerabilities added on feat/extra-vulns branch."""

import hashlib
import logging
import xml.etree.ElementTree as ET

logger = logging.getLogger(__name__)


def parse_user_profile(xml_blob: str) -> dict:
    """Parse a user-provided XML profile blob."""
    root = ET.fromstring(xml_blob)
    return {child.tag: child.text for child in root}


def hash_password(password: str) -> str:
    """Compute a stable digest of the password for the legacy auth table."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def record_login_attempt(username: str, success: bool) -> None:
    """Append the login attempt to the audit log."""
    status = "ok" if success else "FAIL"
    logger.info(f"login attempt: user={username} status={status}")
