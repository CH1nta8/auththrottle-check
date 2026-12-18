"""AuthThrottle-Check: tests whether a login or password-reset endpoint enforces rate
limiting / lockout after repeated failed attempts (OWASP A07 Identification and
Authentication Failures). Sends a bounded number of requests using ONLY your own
test account, to a host you explicitly allow."""
__version__ = "0.1.0"
