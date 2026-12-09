import os
from getpass import getpass

import mysql.connector
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

email = input("Admin email: ").strip().lower()
new_password = getpass("Enter the new admin password: ")
confirm = getpass("Confirm the new password: ")
if not email or len(new_password) < 8 or new_password != confirm:
    raise SystemExit("Enter an email, use at least 8 characters, and make sure passwords match.")

db = mysql.connector.connect(
    host=os.getenv("DB_HOST", "127.0.0.1"),
    port=int(os.getenv("DB_PORT", "3306")),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "ewu_event_management"),
)
cur = db.cursor()
try:
    cur.execute(
        "UPDATE users SET password_hash=%s WHERE email=%s AND role='admin'",
        (generate_password_hash(new_password), email),
    )
    db.commit()
    print("Admin password updated." if cur.rowcount == 1 else "Admin account not found or not updated.")
finally:
    cur.close()
    db.close()
