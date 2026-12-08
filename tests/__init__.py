"""Make tests a package and publish a valid audit key before app imports."""

import base64
import os

# app.main calls create_app() -> load_settings() at import. That exits when
# AUDIT_ENCRYPTION_KEY is missing or is not 32 decoded bytes.
os.environ["AUDIT_ENCRYPTION_KEY"] = base64.b64encode(
    b"0123456789abcdef0123456789abcdef"
).decode("ascii")
