"""
Security utilities for HMAC-based request signing.

HMAC signature se verify karte hain ke request legitimate hai aur tamper nahi hua.
"""

import hmac
import hashlib
import json
import logging
from django.conf import settings

logger = logging.getLogger(__name__)


def sign_request(payload, secret_key=None):
    """
    Request को sign करो HMAC-SHA256 से।
    
    Args:
        payload: dict ya string जो sign करना है
        secret_key: signing key (default: settings से)
    
    Returns:
        str: HMAC signature (hexadecimal)
    """
    if secret_key is None:
        secret_key = settings.LICENSE_VERIFICATION_SECRET

    # Payload को JSON string me convert karo agar dict hai
    if isinstance(payload, dict):
        payload_str = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    else:
        payload_str = str(payload)

    # HMAC-SHA256 signature generate karo
    signature = hmac.new(
        secret_key.encode('utf-8'),
        payload_str.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()

    return signature


def verify_signature(payload, signature, secret_key=None):
    """
    HMAC signature को verify करो।
    
    Args:
        payload: dict ya string जिसे verify करना है
        signature: received signature (hexadecimal)
        secret_key: verification key (default: settings से)
    
    Returns:
        bool: True अगर signature valid है
    """
    if secret_key is None:
        secret_key = settings.LICENSE_VERIFICATION_SECRET

    try:
        # Expected signature calculate karo
        expected_signature = sign_request(payload, secret_key)
        
        # Timing-safe comparison करो (brute force attack को prevent करने के लिए)
        return hmac.compare_digest(expected_signature, signature)
    except Exception as e:
        logger.error(f"Signature verification error: {str(e)}")
        return False


def extract_client_ip(request):
    """
    Client IP address extract करो request से।
    
    यह proxy के पीछे भी काम करता है।
    """
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0].strip()
    else:
        ip = request.META.get('REMOTE_ADDR', '0.0.0.0')
    return ip


def get_verification_payload(license_key, domain=None):
    """
    Verification request के लिए payload generate करो।
    
    यह payload sign करना है client के पास।
    """
    payload = {
        'license_key': license_key,
    }
    if domain:
        payload['domain'] = domain
    return payload
