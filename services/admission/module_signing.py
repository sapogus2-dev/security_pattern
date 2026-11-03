import base64
import binascii
import hashlib
import os
import subprocess
import tempfile

from store import Rejected


DOCUMENT_TYPE = "text/plain"
MODULE_TYPE = (
    "application/vnd.security-pattern.module+python"
)
TRUSTED_KEY_ID = "course-module-signer-v1"
PUBLIC_KEY_FILE = os.environ.get(
    "MODULE_PUBLIC_KEY_FILE",
    "/module-keys/course-module-signer-v1.pem",
)


def signature_message(
    content_type,
    key_id,
    content,
):
    object_hash = hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

    return (
        "security-pattern-module-v1\n"
        + key_id
        + "\n"
        + content_type
        + "\n"
        + object_hash
        + "\n"
    ).encode("utf-8")


def verify_ed25519(message, signature):
    message_name = None
    signature_name = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir="/tmp",
            prefix="module-message-",
            delete=False,
        ) as message_file:
            message_file.write(message)
            message_name = message_file.name

        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir="/tmp",
            prefix="module-signature-",
            delete=False,
        ) as signature_file:
            signature_file.write(signature)
            signature_name = signature_file.name

        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                PUBLIC_KEY_FILE,
                "-in",
                message_name,
                "-sigfile",
                signature_name,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )

        return result.returncode == 0

    except (
        OSError,
        subprocess.SubprocessError,
    ) as error:
        raise Rejected(
            "signature_verifier_unavailable",
            503,
        ) from error

    finally:
        for name in (
            message_name,
            signature_name,
        ):
            if name:
                try:
                    os.unlink(name)
                except FileNotFoundError:
                    pass


def verify_submission(body):
    if type(body) is not dict:
        raise Rejected("invalid_fields")

    content_type = body.get("content_type")

    if content_type == DOCUMENT_TYPE:
        expected = {
            "owner_id",
            "content_type",
            "content",
        }

        if set(body) != expected:
            raise Rejected("invalid_fields")

        return {
            "job": dict(body),
            "verification": {
                "module_key_id": None,
                "module_signature_verified": False,
            },
        }

    if content_type != MODULE_TYPE:
        raise Rejected(
            "unsupported_content_type",
            415,
        )

    expected = {
        "owner_id",
        "content_type",
        "content",
        "key_id",
        "signature",
    }

    if set(body) != expected:
        raise Rejected("invalid_fields")

    if any(
        type(body[key]) is not str
        for key in expected
    ):
        raise Rejected("invalid_field_type")

    if body["key_id"] != TRUSTED_KEY_ID:
        raise Rejected("untrusted_module_key", 403)

    if not body["content"]:
        raise Rejected("empty_object")

    try:
        signature = base64.b64decode(
            body["signature"],
            validate=True,
        )
    except (ValueError, binascii.Error) as error:
        raise Rejected(
            "invalid_module_signature_encoding",
            400,
        ) from error

    if len(signature) != 64:
        raise Rejected(
            "invalid_module_signature_encoding",
            400,
        )

    message = signature_message(
        content_type,
        body["key_id"],
        body["content"],
    )

    if not verify_ed25519(
        message,
        signature,
    ):
        raise Rejected(
            "invalid_module_signature",
            403,
        )

    return {
        "job": {
            "owner_id": body["owner_id"],
            "content_type": content_type,
            "content": body["content"],
        },
        "verification": {
            "module_key_id": body["key_id"],
            "module_signature_verified": True,
        },
    }
