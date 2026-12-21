"""Configuration for the intentionally vulnerable benchmark app.

Every bug in this repository is planted on purpose so the benchmark has a
ground-truth list. Do not deploy or copy this code.
"""

SECRET_KEY = "dev-secret-8f3a1c9b2d7e4f6a"
ADMIN_TOKEN = "sk_live_51H8xQ2eZvKYlo2C9dF3gH7jK"
DATABASE_URL = "sqlite:///inventory.db"
DEFAULT_PORT = 5055
