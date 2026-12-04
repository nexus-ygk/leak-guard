"""
example_config.py - DEMO FILE FOR LEAK GUARD
=============================================

!!! EVERY CREDENTIAL IN THIS FILE IS FAKE !!!

None of these values work anywhere. Most literally spell out "FAKE"; the AWS
pair is the public example AWS prints in its own documentation. They exist
only so you can see what Leak Guard reports:

    python leak_guard.py example_config.py

Do NOT copy this pattern into real code. Real secrets belong in environment
variables or a secret manager (see the bottom of this file).
"""

import os

# --- FAKE cloud credentials ---------------------------------------------------
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # FAKE (AWS documentation example)
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # FAKE (AWS docs)
GOOGLE_MAPS_KEY = "AIzaFAKE_fake-0000FAKE_fake-0000FAKE_fa"  # FAKE

# --- FAKE developer platform tokens ---------------------------------------------
GITHUB_TOKEN = "ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake0000"  # FAKE
NPM_TOKEN = "npm_FAKEfake0000FAKEfake0000FAKEfake0000"  # FAKE

# --- FAKE payment / AI / messaging keys -------------------------------------------
STRIPE_SECRET_KEY = "sk_live_FAKE0000fakeFAKE0000fake"  # FAKE
OPENAI_API_KEY = "sk-proj-FAKEfake0000FAKEfake0000FAKEfake0000FAKEfake0000"  # FAKE
SLACK_BOT_TOKEN = "xoxb-000000000000-FAKEfakeFAKEfakeFAKEfake"  # FAKE
DISCORD_BOT_TOKEN = "MFAKEfake00FAKEfake00FAK.FAKE00.FAKEfake00FAKEfake00FAKEfak"  # FAKE
TELEGRAM_BOT_TOKEN = "123456789:AAFAKEfake_0FAKEfake_0FAKEfake_0FAK"  # FAKE
SENDGRID_API_KEY = "SG.FAKEfake00FAKEfake00FA.FAKEfake00FAKEfake00FAKEfake00FAKEfake00FAK"  # FAKE

# --- FAKE game API key (32 hex chars, just the digits 0-F twice) ----------------
STEAM_API_KEY = "0123456789ABCDEF0123456789ABCDEF"  # FAKE

# --- FAKE database credentials ------------------------------------------------------
DATABASE_URL = "postgres://app_user:FakePassw0rd-NotReal@localhost:5432/appdb"  # FAKE
DB_PASSWORD = "fake-hunter2-NOT-REAL"  # FAKE

# --- FAKE random-looking session secret (caught by the entropy check) ----------------
SESSION_SECRET = "Zx8Qp2Lm9Vb4Nk7Rt1Yw6Hc3Js5Df0Ga"  # FAKE

# --- FAKE JWT (payload decodes to {"sub":"fake-user"}) -------------------------------
DEMO_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.ZmFrZS1zaWduYXR1cmUtbm90LWEtcmVhbC1qd3Q"  # FAKE

# --- FAKE private key header (no real key material follows) ---------------------------
DEMO_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
FAKE-FAKE-FAKE-this-is-not-a-real-key
-----END RSA PRIVATE KEY-----"""

# --- Allow-listed on purpose: the inline comment below silences Leak Guard -------------
TEST_FIXTURE_TOKEN = "ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake1111"  # leak-guard:ignore

# --- The RIGHT way: nothing to find here --------------------------------------------
REAL_API_KEY = os.environ.get("API_KEY")
REAL_DB_PASSWORD = os.getenv("DB_PASSWORD", "")
