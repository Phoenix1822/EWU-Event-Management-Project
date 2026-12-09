import os
from getpass import getpass
from dotenv import load_dotenv
import mysql.connector
from werkzeug.security import generate_password_hash

load_dotenv()
conn = mysql.connector.connect(
    host=os.getenv("DB_HOST", "127.0.0.1"),
    port=int(os.getenv("DB_PORT", "3306")),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "ewu_event_management")
)
cur = conn.cursor()
name = input("Admin name: ").strip()
email = input("Admin email: ").strip().lower()
password = getpass("Admin password (minimum 8 characters): ")
if not name or not email or len(password) < 8:
    raise SystemExit("Name/email required; password must be at least 8 characters.")
try:
    cur.execute(
        "INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,'admin')",
        (name,email,generate_password_hash(password))
    )
    conn.commit()
    print("Admin account created. You can now log in.")
except mysql.connector.Error as exc:
    conn.rollback()
    print("Could not create admin:", exc)
finally:
    cur.close()
    conn.close()
