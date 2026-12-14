ScamShield Vercel/TiDB deployment patch

Copy these files into the ROOT of your existing cloned GitHub repository,
allowing them to overwrite existing files:
- app.py (new root Vercel entry point)
- backend/app.py (adds production email OTP via SMTP and secure session cookie settings)
- backend/config.py (TiDB host/port and TLS options)
- requirements.txt (runtime dependencies)
- .python-version (Python 3.12)

Vercel project settings: Framework Preset Other or Flask auto-detection; Root Directory ./;
leave Build Command and Output Directory blank.

Vercel Environment Variables required:
DB_HOST, DB_PORT=4000, DB_USER, DB_PASSWORD, DB_NAME=scamshield_db,
SECRET_KEY (long random secret), OTP_DEV_MODE=False,
SMTP_HOST, SMTP_PORT=587, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM.

Optional: DB_SSL_CA_PATH pointing to the TiDB CA PEM file included in the function bundle.
When DB_SSL_CA_PATH (or backend/certs/tidb-ca.pem) exists, certificate and hostname
verification are enabled. Otherwise the connector still requires TLS encryption but does
not perform CA/hostname verification.

Keep all secrets out of GitHub. Do not add .env or SQL database backups to the repository.
