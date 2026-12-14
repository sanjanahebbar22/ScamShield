# ScamShield deployment preparation

This copy excludes the local virtual environment, .env secrets, Python cache files,
and local uploads. It declares the Flask entry point for Vercel.

Before production:
- Configure DB_HOST, DB_USER, DB_PASSWORD, DB_NAME and SECRET_KEY in Vercel.
- Set OTP_DEV_MODE=False and configure real email delivery.
- Export and import the required MySQL schema/data into a hosted MySQL provider.
- Review file upload and QR analysis behavior in Vercel's serverless environment.
