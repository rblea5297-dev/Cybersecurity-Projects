"""
AWS helper utilities for S3 security scanning.

Provides robust AWS client management with automatic retry logic,
rate limiting, and error handling.
"""

import time
import logging
from typing import Optional, Dict, Any, Callable
from functools import wraps
import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    BotoCoreError
)

from .exceptions import (
    CredentialsException,
    PermissionException,
    ThrottlingException,
    BucketAccessException
)

logger = logging.getLogger(__name__)


def retry_with_backoff(
    max_retries: int = 5,
    initial_delay: float = 1.0,
    backoff_factor: float = 2.0,
    max_delay: float = 60.0
):
    """
    Decorator for retrying functions with exponential backoff.

    Implements exponential backoff retry logic for handling transient failures
    and AWS API throttling. The delay between retries increases exponentially
    to reduce load on AWS services.

    Args:
        max_retries: Maximum number of retry attempts (default: 5)
        initial_delay: Initial delay in seconds before first retry (default: 1.0)
        backoff_factor: Multiplier for delay after each retry (default: 2.0)
        max_delay: Maximum delay between retries in seconds (default: 60.0)

    Returns:
        Decorated function with retry logic

    Time Complexity: O(1) per retry (excluding decorated function)
    Space Complexity: O(1)

    Example:
        @retry_with_backoff(max_retries=3, initial_delay=2.0)
        def fetch_bucket_policy(bucket_name):
            return s3_client.get_bucket_policy(Bucket=bucket_name)

    Retry Schedule (default params):
        Attempt 1: immediate
        Attempt 2: after 1 second
        Attempt 3: after 2 seconds
        Attempt 4: after 4 seconds
        Attempt 5: after 8 seconds
        Attempt 6: after 16 seconds
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            delay = initial_delay
            last_exception = None

            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)

                except ClientError as e:
                    error_code = e.response.get('Error', {}).get('Code', '')

                    # Don't retry on permission errors
                    if error_code in ['AccessDenied', 'Forbidden', 'InvalidAccessKeyId']:
                        raise PermissionException(
                            f"Permission denied: {e.response['Error'].get('Message', str(e))}"
                        )

                    # Handle throttling with backoff
                    if error_code in ['ThrottlingException', 'RequestLimitExceeded',
                                     'TooManyRequestsException', 'SlowDown']:
                        last_exception = ThrottlingException(
                            f"API throttled: {e.response['Error'].get('Message', str(e))}"
                        )
                        logger.warning(
                            f"Throttled on attempt {attempt + 1}/{max_retries + 1}. "
                            f"Retrying in {delay:.1f}s..."
                        )

                    # Handle transient errors
                    elif error_code in ['ServiceUnavailable', 'InternalError',
                                       'RequestTimeout']:
                        last_exception = e
                        logger.warning(
                            f"Transient error on attempt {attempt + 1}/{max_retries + 1}: "
                            f"{error_code}. Retrying in {delay:.1f}s..."
                        )

                    # Don't retry on other errors
                    else:
                        raise

                except (BotoCoreError, Exception) as e:
                    # Don't retry on unexpected errors
                    logger.error(f"Unexpected error: {str(e)}")
                    raise

                # If this was the last attempt, raise the exception
                if attempt == max_retries:
                    if last_exception:
                        raise last_exception
                    break

                # Sleep before retry with exponential backoff
                time.sleep(delay)
                delay = min(delay * backoff_factor, max_delay)

            # Should not reach here, but just in case
            if last_exception:
                raise last_exception

        return wrapper
    return decorator


class AWSClientManager:
    """
    Manages AWS client creation and configuration with best practices.

    Provides centralized AWS client management with:
    - Automatic retry configuration
    - Connection pooling
    - Timeout settings
    - Signature version handling
    - Multi-region support

    Time Complexity: O(1) for client creation
    Space Complexity: O(r) where r = number of regions cached

    Example:
        manager = AWSClientManager(profile='production', max_retries=5)
        s3_client = manager.get_s3_client()
        s3_client_eu = manager.get_s3_client(region='eu-west-1')
    """

    def __init__(
        self,
        profile: Optional[str] = None,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        session_token: Optional[str] = None,
        region: str = 'us-east-1',
        max_retries: int = 5,
        timeout: int = 60
    ):
        """
        Initialize AWS client manager.

        Args:
            profile: AWS CLI profile name (optional)
            access_key: AWS access key ID (optional, overrides profile)
            secret_key: AWS secret access key (optional, overrides profile)
            session_token: AWS session token for temporary credentials (optional)
            region: Default AWS region (default: 'us-east-1')
            max_retries: Maximum number of retries for AWS API calls (default: 5)
            timeout: Timeout in seconds for AWS API calls (default: 60)

        Raises:
            CredentialsException: If credentials are missing or invalid
        """
        self.region = region
        self.max_retries = max_retries
        self.timeout = timeout
        self._clients: Dict[str, Any] = {}  # Cache for clients by region

        # Create boto3 session with credentials
        try:
            if access_key and secret_key:
                # Use explicit credentials
                self.session = boto3.Session(
                    aws_access_key_id=access_key,
                    aws_secret_access_key=secret_key,
                    aws_session_token=session_token,
                    region_name=region
                )
                logger.info("Using explicit AWS credentials")
            elif profile:
                # Use named profile
                self.session = boto3.Session(profile_name=profile, region_name=region)
                logger.info(f"Using AWS profile: {profile}")
            else:
                # Use default credential chain (environment, instance profile, etc.)
                self.session = boto3.Session(region_name=region)
                logger.info("Using default AWS credential chain")

            # Verify credentials by making a test call
            self._verify_credentials()

        except (NoCredentialsError, PartialCredentialsError) as e:
            raise CredentialsException(
                f"AWS credentials not found or incomplete. "
                f"Please configure credentials using AWS CLI, environment variables, "
                f"or provide explicit credentials. Error: {str(e)}"
            )
        except ClientError as e:
            raise CredentialsException(
                f"Invalid AWS credentials: {e.response['Error'].get('Message', str(e))}"
            )

    def _verify_credentials(self):
        """
        Verify AWS credentials are valid by making a test API call.

        Raises:
            CredentialsException: If credentials are invalid or expired
        """
        try:
            sts_client = self.session.client('sts')
            identity = sts_client.get_caller_identity()
            logger.info(
                f"Authenticated as: {identity['Arn']} "
                f"(Account: {identity['Account']})"
            )
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code in ['ExpiredToken', 'InvalidClientTokenId']:
                raise CredentialsException(
                    f"AWS credentials have expired: "
                    f"{e.response['Error'].get('Message', str(e))}"
                )
            raise CredentialsException(f"Failed to verify credentials: {str(e)}")

    def get_s3_client(self, region: Optional[str] = None):
        """
        Get S3 client for specified region with optimized configuration.

        Uses client caching to reuse clients for the same region, reducing
        overhead of client creation.

        Args:
            region: AWS region (uses default if not specified)

        Returns:
            boto3 S3 client configured with retry logic and timeouts

        Time Complexity: O(1) - cached client lookup
        Space Complexity: O(1) per unique region
        """
        target_region = region or self.region
        cache_key = f"s3_{target_region}"

        # Return cached client if available
        if cache_key in self._clients:
            return self._clients[cache_key]

        # Configure client with retry logic and timeouts
        config = Config(
            region_name=target_region,
            retries={
                'max_attempts': self.max_retries,
                'mode': 'adaptive'  # Adaptive retry mode for better handling
            },
            connect_timeout=self.timeout,
            read_timeout=self.timeout,
            max_pool_connections=50,  # Support concurrent requests
            signature_version='s3v4'  # Use SigV4 for all regions
        )

        # Create and cache client
        client = self.session.client('s3', config=config)
        self._clients[cache_key] = client
        logger.debug(f"Created S3 client for region: {target_region}")

        return client

    def get_account_id(self) -> str:
        """
        Get AWS account ID for current credentials.

        Returns:
            AWS account ID as string

        Time Complexity: O(1) - single API call
        Space Complexity: O(1)
        """
        try:
            sts_client = self.session.client('sts')
            identity = sts_client.get_caller_identity()
            return identity['Account']
        except ClientError as e:
            raise CredentialsException(f"Failed to get account ID: {str(e)}")

    def clear_cache(self):
        """
        Clear cached clients. Useful for long-running processes or testing.

        Time Complexity: O(1)
        Space Complexity: O(1)
        """
        self._clients.clear()
        logger.debug("Cleared AWS client cache")
