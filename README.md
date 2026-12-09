# EWU Campus Event Management System — Flask + MySQL

This project uses the nine-table `ewu_event_management` schema supplied with the CSE302 database project. It is designed for local development with XAMPP MariaDB/MySQL and VS Code.

## Requirements
- Python 3.10+
- XAMPP with MySQL/MariaDB running
- The existing `ewu_event_management` database imported in phpMyAdmin

**Important:** Do not re-import the original SQL script over an existing database without taking a backup. The script begins by dropping and recreating the database.

## Setup on Windows / VS Code
1. Extract the ZIP and open the `EWU_CSE302_Phase4_Flask_Backend` folder in VS Code.
2. Open Terminal and run:
   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and set a long random `SECRET_KEY`. Keep `DB_HOST=127.0.0.1`, `DB_PORT=3306`, and `DB_NAME=ewu_event_management`. Set `DB_PASSWORD` if your MySQL root account has a password.
4. Start MySQL in XAMPP.
5. Run `python create_admin.py` to create an administrator account if you do not already have one.
6. Run `python app.py` and open `http://127.0.0.1:5000/health`. Expected response: `{"application":"ok","database":"connected"}`.
7. Open `http://127.0.0.1:5000`.

## Implemented functionality
- Student and organizer registration; password hashing; login/logout; role-protected routes.
- CSRF token validation for every POST form; HTTP-only and SameSite session cookies; session renewal on login.
- Public published-event listing and search.
- Organizer event proposal submission, own-event editing, participant list, attendance marking, and deletion/cancellation.
- Admin proposal approval/rejection, event CRUD, category CRUD, venue CRUD, and user listing.
- Student event registration, duplicate prevention, capacity checks, cancellation, and registration history.
- Attendance insert/update for registered participants.
- Parameterized SQL statements throughout; server-side validation and ownership checks.

## Notes / limitations
- Admin user accounts are view-only; profile-safe account role conversion/deletion is not implemented.
- Deleting an event that has registrations changes its status to `cancelled` to preserve registration history. Events without registrations can be deleted.
- This is a course-project development build, not a production deployment. For deployment, use HTTPS and set `COOKIE_SECURE=1`, use a dedicated least-privilege database account, rotate secrets, and run with a production WSGI server.

## Create the first admin
```powershell
python create_admin.py
```
The admin script prompts for name, email and password. Do not use sample SQL accounts with placeholder password hashes as real logins.
