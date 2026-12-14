Vercel static asset fix for ScamShield

Copy backend/app.py into the existing repository's backend folder and replace the existing file.
Copy the public folder into the repository root and merge it if prompted.

This keeps frontend HTML pages served by Flask while CSS/JS/images are served from Vercel's public CDN.
Do not commit .env files, passwords, or SQL database backups.
