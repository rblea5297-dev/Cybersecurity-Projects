"""
Custom exceptions for S3 Security Scanner.

These exceptions provide clear error handling for different failure scenarios
encountered during S3 security auditing.
"""


class S3ScannerException(Exception):
    """Base exception for S3 scanner errors."""
    pass


class CredentialsException(S3ScannerException):
    """
    Raised when AWS credentials are missing, invalid, or expired.

    Common causes:
    - No AWS credentials configured
    - Expired temporary credentials
    - Invalid access key/secret key
    """
    pass


class PermissionException(S3ScannerException):
    """
    Raised when the scanner lacks necessary IAM permissions.

    Required permissions:
    - s3:ListAllMyBuckets
    - s3:GetBucketLocation
    - s3:GetBucketPublicAccessBlock
    - s3:GetEncryptionConfiguration
    - s3:GetBucketVersioning
    - s3:GetBucketLogging
    - s3:GetBucketAcl
    - s3:GetBucketPolicy
    - s3:GetBucketPolicyStatus
    """
    pass


class ThrottlingException(S3ScannerException):
    """
    Raised when AWS API rate limits are exceeded.

    AWS S3 has the following rate limits:
    - List operations: ~5,500 requests per second per prefix
    - GET operations: ~5,500 requests per second per prefix
    - PUT/COPY/POST/DELETE: ~3,500 requests per second per prefix
    """
    pass


class BucketAccessException(S3ScannerException):
    """
    Raised when unable to access a specific bucket.

    Common causes:
    - Bucket in different region (region mismatch)
    - Bucket policy denies access
    - Bucket owner account restrictions
    """
    pass


class ConfigurationException(S3ScannerException):
    """
    Raised when scanner configuration is invalid.

    Common causes:
    - Invalid configuration file format
    - Missing required configuration parameters
    - Invalid configuration values
    """
    pass
