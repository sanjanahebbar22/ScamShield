import os
from pathlib import Path

import mysql.connector
from dotenv import load_dotenv

# Local development may use .env; Vercel supplies values through Environment Variables.
load_dotenv()


def get_db_connection():
    """Create a short-lived TLS connection to the hosted TiDB MySQL endpoint."""
    required = ("DB_HOST", "DB_USER", "DB_PASSWORD", "DB_NAME")
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        raise RuntimeError("Missing database environment variables: " + ", ".join(missing))

    options = {
        "host": os.environ["DB_HOST"],
        "port": int(os.getenv("DB_PORT", "4000")),
        "user": os.environ["DB_USER"],
        "password": os.environ["DB_PASSWORD"],
        "database": os.environ["DB_NAME"],
        "connection_timeout": 10,
        "ssl_disabled": False,
        "use_pure": True,
    }

    # Include the TiDB CA certificate in the deployment bundle and set
    # DB_SSL_CA_PATH to its path to enable certificate and hostname verification.
    ca_path = os.getenv("DB_SSL_CA_PATH")
    if not ca_path:
        candidate = Path(__file__).resolve().parent / "certs" / "tidb-ca.pem"
        if candidate.is_file():
            ca_path = str(candidate)

    if ca_path:
        options.update({
            "ssl_ca": ca_path,
            "ssl_verify_cert": True,
            "ssl_verify_identity": True,
        })

    return mysql.connector.connect(**options)
