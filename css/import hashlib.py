"""HMAC-SHA256 learning example (separate from the website)."""
import hashlib
import hmac as stdlib_hmac


def hmac(key: str, message: str) -> bytes:
    """Return a standard HMAC-SHA256 digest for UTF-8 text."""
    return stdlib_hmac.new(key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()


if __name__ == "__main__":
    # Example value only; never use a hardcoded key in a production application.
    print(hmac("example-key", "Hello, World!").hex())
