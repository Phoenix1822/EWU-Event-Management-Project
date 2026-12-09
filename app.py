import os
import secrets
from datetime import datetime
from functools import wraps

import mysql.connector
from mysql.connector import IntegrityError, Error
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=__import__("datetime").timedelta(hours=8),
)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "ewu_event_management"),
    "charset": "utf8mb4",
    "use_unicode": True,
}


def get_db():
    return mysql.connector.connect(**DB_CONFIG)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") not in allowed_roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator



@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        saved = session.get("csrf_token", "")
        if not sent or not saved or not secrets.compare_digest(sent, saved):
            abort(400, description="Invalid or expired form token. Refresh the page and try again.")


@app.context_processor
def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}


@app.route("/")
def index():
    return redirect(url_for("events"))


@app.route("/health")
def health():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT 1")
        cur.fetchone()
        cur.close()
        conn.close()
        return {"application": "ok", "database": "connected"}, 200
    except Error:
        return {"application": "ok", "database": "error"}, 500


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "student")
        student_number = request.form.get("student_number", "").strip()
        department = request.form.get("department", "").strip()
        batch = request.form.get("batch", "").strip()
        organization_name = request.form.get("organization_name", "").strip()
        if not name or len(name) > 120 or not email or len(email) > 255 or len(password) < 8:
            flash("Enter valid name/email and use a password of at least 8 characters.", "danger")
        elif role not in ("student", "organizer"):
            flash("Only student and organizer self-registration is allowed.", "danger")
        elif role == "student" and not student_number:
            flash("Student number is required.", "danger")
        elif role == "organizer" and not organization_name:
            flash("Organization name is required.", "danger")
        else:
            conn = get_db(); cur = conn.cursor()
            try:
                cur.execute("INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)",
                            (name, email, generate_password_hash(password), role))
                uid = cur.lastrowid
                if role == "student":
                    cur.execute("INSERT INTO students(user_id,student_number,department,batch) VALUES(%s,%s,%s,%s)",
                                (uid, student_number, department or None, batch or None))
                else:
                    cur.execute("INSERT INTO organizers(user_id,organization_name) VALUES(%s,%s)", (uid, organization_name))
                conn.commit(); flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except IntegrityError:
                conn.rollback(); flash("That email or student number is already in use.", "danger")
            except Error:
                conn.rollback(); flash("Could not create the account. Check the form and database.", "danger")
            finally:
                cur.close(); conn.close()
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = get_db(); cur = conn.cursor(dictionary=True)
        try:
            cur.execute("SELECT user_id,name,email,password_hash,role FROM users WHERE email=%s", (email,))
            user = cur.fetchone()
        except Error:
            user = None; flash("Cannot connect to the database. Check XAMPP and .env.", "danger")
        finally:
            cur.close(); conn.close()
        if user and "$" in user["password_hash"] and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["user_id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            flash(f"Welcome, {user['name']}!", "success")
            return redirect(url_for("dashboard"))
        if user is not None:
            flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear(); flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    role = session["role"]
    conn = get_db(); cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT COUNT(*) total FROM events")
        total_events = cur.fetchone()["total"]
        cur.execute("SELECT COUNT(*) total FROM registrations WHERE status='registered'")
        total_registrations = cur.fetchone()["total"]
        if role == "student":
            cur.execute("SELECT student_id FROM students WHERE user_id=%s", (session["user_id"],))
            p = cur.fetchone(); sid = p["student_id"] if p else 0
            cur.execute("""SELECT e.event_id,e.title,e.event_date,e.status,r.status registration_status,
                           r.registration_id FROM registrations r JOIN events e ON e.event_id=r.event_id
                           WHERE r.student_id=%s ORDER BY r.registered_at DESC""", (sid,))
            my_events = cur.fetchall()
            cur.execute("SELECT name,email,student_number,department,batch FROM users u JOIN students s ON s.user_id=u.user_id WHERE u.user_id=%s", (session["user_id"],))
            profile = cur.fetchone()
        elif role == "organizer":
            cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s", (session["user_id"],))
            p = cur.fetchone(); oid = p["organizer_id"] if p else 0
            cur.execute("""SELECT e.event_id,e.title,e.event_date,e.status,e.capacity,
                           (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.event_id AND r.status='registered') registered_count
                           FROM events e WHERE e.organizer_id=%s ORDER BY e.event_date DESC""", (oid,))
            my_events = cur.fetchall(); profile = None
        else:
            cur.execute("SELECT event_id,title,event_date,status,capacity FROM events ORDER BY event_date DESC LIMIT 15")
            my_events = cur.fetchall(); profile = None
        return render_template("dashboard.html", role=role, total_events=total_events,
                               total_registrations=total_registrations, my_events=my_events, profile=profile)
    finally:
        cur.close(); conn.close()


@app.route("/events")
def events():
    search = request.args.get("q", "").strip()
    conn = get_db(); cur = conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT e.event_id,e.title,e.event_date,e.capacity,e.status,c.category_name,
                      v.venue_name,o.organization_name,
                      (SELECT COUNT(*) FROM registrations r WHERE r.event_id=e.event_id AND r.status='registered') registered_count
                      FROM events e JOIN event_categories c ON c.category_id=e.category_id
                      JOIN venues v ON v.venue_id=e.venue_id JOIN organizers o ON o.organizer_id=e.organizer_id
                      WHERE e.status='published' AND (%s='' OR e.title LIKE %s OR c.category_name LIKE %s OR v.venue_name LIKE %s)
                      ORDER BY e.event_date""", (search, f"%{search}%", f"%{search}%", f"%{search}%"))
        return render_template("events.html", events=cur.fetchall(), search=search)
    finally:
        cur.close(); conn.close()


def event_form_data(cur):
    cur.execute("SELECT category_id,category_name FROM event_categories ORDER BY category_name"); categories = cur.fetchall()
    cur.execute("SELECT venue_id,venue_name,capacity FROM venues ORDER BY venue_name"); venues = cur.fetchall()
    return categories, venues


@app.route("/events/new", methods=["GET", "POST"])
@roles_required("organizer")
def create_event():
    conn = get_db(); cur = conn.cursor(dictionary=True)
    try:
        categories, venues = event_form_data(cur)
        if request.method == "POST":
            try:
                title = request.form.get("title", "").strip(); category_id = int(request.form.get("category_id", 0))
                venue_id = int(request.form.get("venue_id", 0)); capacity = int(request.form.get("capacity", 0))
                event_date = datetime.fromisoformat(request.form.get("event_date", ""))
                cur.execute("SELECT capacity FROM venues WHERE venue_id=%s", (venue_id,)); venue = cur.fetchone()
                cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s", (session["user_id"],)); org = cur.fetchone()
                if not org or not title or len(title) > 180 or capacity < 1 or not venue or capacity > venue["capacity"]:
                    raise ValueError
                cur.execute("""INSERT INTO events(organizer_id,category_id,venue_id,title,event_date,capacity,status)
                               VALUES(%s,%s,%s,%s,%s,%s,'pending')""",
                            (org["organizer_id"], category_id, venue_id, title, event_date, capacity))
                conn.commit(); flash("Event proposal submitted for admin approval.", "success")
                return redirect(url_for("dashboard"))
            except (ValueError, TypeError, Error):
                conn.rollback(); flash("Check the title, date, category, venue and capacity.", "danger")
        return render_template("event_form.html", event=None, categories=categories, venues=venues, heading="Submit an event proposal")
    finally:
        cur.close(); conn.close()


@app.route("/events/<int:event_id>/edit", methods=["GET", "POST"])
@login_required
def edit_event(event_id):
    if session["role"] not in ("organizer", "admin"):
        abort(403)
    conn = get_db(); cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM events WHERE event_id=%s", (event_id,)); event = cur.fetchone()
        if not event: abort(404)
        if session["role"] == "organizer":
            cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s", (session["user_id"],)); org = cur.fetchone()
            if not org or event["organizer_id"] != org["organizer_id"]: abort(403)
            if event["status"] not in ("pending", "rejected", "published"):
                flash("This event cannot be edited in its current status.", "warning"); return redirect(url_for("dashboard"))
        categories, venues = event_form_data(cur)
        if request.method == "POST":
            try:
                title=request.form.get("title","").strip(); category_id=int(request.form.get("category_id",0))
                venue_id=int(request.form.get("venue_id",0)); capacity=int(request.form.get("capacity",0))
                event_date=datetime.fromisoformat(request.form.get("event_date",""))
                cur.execute("SELECT capacity FROM venues WHERE venue_id=%s",(venue_id,)); venue=cur.fetchone()
                if not title or len(title)>180 or capacity<1 or not venue or capacity>venue["capacity"]: raise ValueError
                cur.execute("UPDATE events SET title=%s,category_id=%s,venue_id=%s,event_date=%s,capacity=%s,status=IF(status='rejected','pending',status) WHERE event_id=%s",
                            (title,category_id,venue_id,event_date,capacity,event_id))
                conn.commit(); flash("Event updated successfully.","success"); return redirect(url_for("dashboard"))
            except (ValueError, TypeError, Error):
                conn.rollback(); flash("Could not update. Check all fields and venue capacity.","danger")
        return render_template("event_form.html",event=event,categories=categories,venues=venues,heading="Edit event")
    finally:
        cur.close(); conn.close()


@app.route("/events/<int:event_id>/delete", methods=["POST"])
@login_required
def delete_event(event_id):
    if session["role"] not in ("organizer", "admin"): abort(403)
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM events WHERE event_id=%s",(event_id,)); event=cur.fetchone()
        if not event: abort(404)
        if session["role"]=="organizer":
            cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s",(session["user_id"],)); org=cur.fetchone()
            if not org or event["organizer_id"]!=org["organizer_id"]: abort(403)
            if event["status"] not in ("pending","rejected"): abort(403)
        cur.execute("SELECT COUNT(*) n FROM registrations WHERE event_id=%s",(event_id,))
        if cur.fetchone()["n"]:
            cur.execute("UPDATE events SET status='cancelled' WHERE event_id=%s",(event_id,))
            flash("Event has registrations, so it was cancelled instead of permanently deleted.","warning")
        else:
            cur.execute("DELETE FROM events WHERE event_id=%s",(event_id,)); flash("Event deleted.","success")
        conn.commit()
    except Error:
        conn.rollback(); flash("Could not delete this event because related records may exist.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("dashboard"))


@app.route("/events/<int:event_id>/register", methods=["POST"])
@roles_required("student")
def register_event(event_id):
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        conn.start_transaction()
        cur.execute("SELECT status,capacity FROM events WHERE event_id=%s FOR UPDATE",(event_id,)); event=cur.fetchone()
        cur.execute("SELECT student_id FROM students WHERE user_id=%s",(session["user_id"],)); student=cur.fetchone()
        if not event or event["status"]!="published" or not student: raise ValueError("This event is not available.")
        cur.execute("SELECT registration_id,status FROM registrations WHERE student_id=%s AND event_id=%s FOR UPDATE",
                    (student["student_id"],event_id)); old=cur.fetchone()
        if old and old["status"]=="registered": raise ValueError("You are already registered.")
        cur.execute("SELECT COUNT(*) n FROM registrations WHERE event_id=%s AND status='registered'",(event_id,))
        if cur.fetchone()["n"]>=event["capacity"]: raise ValueError("This event is full.")
        if old: cur.execute("UPDATE registrations SET status='registered',registered_at=CURRENT_TIMESTAMP WHERE registration_id=%s",(old["registration_id"],))
        else: cur.execute("INSERT INTO registrations(student_id,event_id,status) VALUES(%s,%s,'registered')",(student["student_id"],event_id))
        conn.commit(); flash("You are registered for this event.","success")
    except (ValueError, Error) as exc:
        conn.rollback(); flash(str(exc) if isinstance(exc,ValueError) else "Registration failed. Please try again.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("events"))


@app.route("/registrations/<int:registration_id>/cancel", methods=["POST"])
@roles_required("student")
def cancel_registration(registration_id):
    conn=get_db(); cur=conn.cursor()
    try:
        cur.execute("""UPDATE registrations r JOIN students s ON s.student_id=r.student_id
                       SET r.status='cancelled' WHERE r.registration_id=%s AND s.user_id=%s AND r.status='registered'""",
                    (registration_id,session["user_id"]))
        if cur.rowcount: flash("Registration cancelled.","success")
        else: flash("Registration not found or already cancelled.","warning")
        conn.commit()
    except Error:
        conn.rollback(); flash("Could not cancel registration.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("dashboard"))


@app.route("/organizer/events/<int:event_id>/participants")
@roles_required("organizer", "admin")
def participants(event_id):
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM events WHERE event_id=%s",(event_id,)); event=cur.fetchone()
        if not event: abort(404)
        if session["role"]=="organizer":
            cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s",(session["user_id"],)); org=cur.fetchone()
            if not org or org["organizer_id"]!=event["organizer_id"]: abort(403)
        cur.execute("""SELECT r.registration_id,r.status,s.student_number,u.name,u.email,
                       a.attended,a.checked_in_at FROM registrations r JOIN students s ON s.student_id=r.student_id
                       JOIN users u ON u.user_id=s.user_id LEFT JOIN attendance a ON a.registration_id=r.registration_id
                       WHERE r.event_id=%s ORDER BY u.name""",(event_id,))
        return render_template("participants.html",event=event,participants=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/registrations/<int:registration_id>/attendance", methods=["POST"])
@roles_required("organizer", "admin")
def mark_attendance(registration_id):
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT r.registration_id,r.status,e.organizer_id FROM registrations r
                       JOIN events e ON e.event_id=r.event_id WHERE r.registration_id=%s""",(registration_id,)); row=cur.fetchone()
        if not row: abort(404)
        if session["role"]=="organizer":
            cur.execute("SELECT organizer_id FROM organizers WHERE user_id=%s",(session["user_id"],)); org=cur.fetchone()
            if not org or org["organizer_id"]!=row["organizer_id"]: abort(403)
        if row["status"]!="registered": raise ValueError
        attended=1 if request.form.get("attended")=="1" else 0
        cur.execute("""INSERT INTO attendance(registration_id,attended,checked_in_at) VALUES(%s,%s,%s)
                       ON DUPLICATE KEY UPDATE attended=VALUES(attended),checked_in_at=VALUES(checked_in_at)""",
                    (registration_id,attended,datetime.now() if attended else None))
        conn.commit(); flash("Attendance updated.","success")
    except (ValueError,Error):
        conn.rollback(); flash("Could not update attendance for this registration.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("participants",event_id=request.form.get("event_id", type=int) or 0))


@app.route("/admin/approvals")
@roles_required("admin")
def approvals():
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT e.event_id,e.title,e.event_date,e.capacity,o.organization_name
                       FROM events e JOIN organizers o ON o.organizer_id=e.organizer_id
                       WHERE e.status='pending' ORDER BY e.event_date""")
        return render_template("approvals.html",events=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/admin/events/<int:event_id>/decision",methods=["POST"])
@roles_required("admin")
def decide_event(event_id):
    decision=request.form.get("decision")
    if decision not in ("approved","rejected"):
        flash("Invalid decision.","danger"); return redirect(url_for("approvals"))
    conn=get_db(); cur=conn.cursor()
    try:
        conn.start_transaction(); cur.execute("SELECT status FROM events WHERE event_id=%s FOR UPDATE",(event_id,)); row=cur.fetchone()
        if not row or row[0]!="pending": raise ValueError
        cur.execute("INSERT INTO event_approvals(event_id,admin_user_id,decision,comments) VALUES(%s,%s,%s,%s)",
                    (event_id,session["user_id"],decision,request.form.get("comments","").strip()[:500] or None))
        cur.execute("UPDATE events SET status=%s WHERE event_id=%s",("published" if decision=="approved" else "rejected",event_id))
        conn.commit(); flash(f"Event {decision}.","success")
    except (ValueError,Error):
        conn.rollback(); flash("Could not process this approval.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("approvals"))


@app.route("/admin/events")
@roles_required("admin")
def admin_events():
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT e.event_id,e.title,e.event_date,e.status,e.capacity,o.organization_name
                       FROM events e JOIN organizers o ON o.organizer_id=e.organizer_id ORDER BY e.event_date DESC""")
        return render_template("admin_events.html",events=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/admin/categories", methods=["GET", "POST"])
@roles_required("admin")
def admin_categories():
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        if request.method=="POST":
            name=request.form.get("category_name","").strip()
            if not name or len(name)>80:
                flash("Category name is required (maximum 80 characters).","danger")
            else:
                try:
                    cur.execute("INSERT INTO event_categories(category_name) VALUES(%s)",(name,)); conn.commit()
                    flash("Category created.","success")
                except IntegrityError:
                    conn.rollback(); flash("That category already exists.","danger")
        cur.execute("SELECT category_id,category_name FROM event_categories ORDER BY category_name")
        return render_template("admin_categories.html",categories=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/admin/categories/<int:category_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def edit_category(category_id):
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT category_id,category_name FROM event_categories WHERE category_id=%s",(category_id,)); category=cur.fetchone()
        if not category: abort(404)
        if request.method=="POST":
            name=request.form.get("category_name","").strip()
            if not name or len(name)>80:
                flash("Enter a category name up to 80 characters.","danger")
            else:
                try:
                    cur.execute("UPDATE event_categories SET category_name=%s WHERE category_id=%s",(name,category_id)); conn.commit()
                    flash("Category updated.","success"); return redirect(url_for("admin_categories"))
                except IntegrityError:
                    conn.rollback(); flash("That category name is already used.","danger")
        return render_template("edit_lookup.html",heading="Edit category",field_label="Category name",field_name="category_name",value=category["category_name"],action=url_for("edit_category",category_id=category_id))
    finally:
        cur.close(); conn.close()


@app.route("/admin/categories/<int:category_id>/delete", methods=["POST"])
@roles_required("admin")
def delete_category(category_id):
    conn=get_db(); cur=conn.cursor()
    try:
        cur.execute("DELETE FROM event_categories WHERE category_id=%s",(category_id,)); conn.commit()
        flash("Category deleted.","success") if cur.rowcount else flash("Category not found.","warning")
    except Error:
        conn.rollback(); flash("Category is in use by an event and cannot be deleted.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("admin_categories"))


@app.route("/admin/venues", methods=["GET", "POST"])
@roles_required("admin")
def admin_venues():
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        if request.method=="POST":
            name=request.form.get("venue_name","").strip()
            try: capacity=int(request.form.get("capacity",0))
            except ValueError: capacity=0
            if not name or len(name)>120 or capacity<1:
                flash("Enter a venue name and a positive capacity.","danger")
            else:
                try:
                    cur.execute("INSERT INTO venues(venue_name,capacity) VALUES(%s,%s)",(name,capacity)); conn.commit()
                    flash("Venue created.","success")
                except IntegrityError:
                    conn.rollback(); flash("That venue already exists.","danger")
        cur.execute("SELECT venue_id,venue_name,capacity FROM venues ORDER BY venue_name")
        return render_template("admin_venues.html",venues=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/admin/venues/<int:venue_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
def edit_venue(venue_id):
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT venue_id,venue_name,capacity FROM venues WHERE venue_id=%s",(venue_id,)); venue=cur.fetchone()
        if not venue: abort(404)
        if request.method=="POST":
            name=request.form.get("venue_name","").strip()
            try: capacity=int(request.form.get("capacity",0))
            except ValueError: capacity=0
            if not name or len(name)>120 or capacity<1:
                flash("Enter a venue name and a positive capacity.","danger")
            else:
                cur.execute("SELECT COALESCE(MAX(capacity),0) AS max_event_capacity FROM events WHERE venue_id=%s",(venue_id,))
                max_event_capacity=cur.fetchone()["max_event_capacity"]
                if capacity < max_event_capacity:
                    flash(f"Venue capacity cannot be lower than an existing event capacity ({max_event_capacity}).","danger")
                else:
                    try:
                        cur.execute("UPDATE venues SET venue_name=%s,capacity=%s WHERE venue_id=%s",(name,capacity,venue_id)); conn.commit()
                        flash("Venue updated.","success"); return redirect(url_for("admin_venues"))
                    except IntegrityError:
                        conn.rollback(); flash("That venue name is already used.","danger")
        return render_template("edit_venue.html",venue=venue)
    finally:
        cur.close(); conn.close()


@app.route("/admin/venues/<int:venue_id>/delete", methods=["POST"])
@roles_required("admin")
def delete_venue(venue_id):
    conn=get_db(); cur=conn.cursor()
    try:
        cur.execute("DELETE FROM venues WHERE venue_id=%s",(venue_id,)); conn.commit()
        flash("Venue deleted.","success") if cur.rowcount else flash("Venue not found.","warning")
    except Error:
        conn.rollback(); flash("Venue is assigned to an event and cannot be deleted.","danger")
    finally:
        cur.close(); conn.close()
    return redirect(url_for("admin_venues"))


@app.route("/admin/users")
@roles_required("admin")
def admin_users():
    conn=get_db(); cur=conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT user_id,name,email,role,created_at FROM users ORDER BY created_at DESC")
        return render_template("admin_users.html",users=cur.fetchall())
    finally:
        cur.close(); conn.close()


@app.route("/admin/users/<int:user_id>/role",methods=["POST"])
@roles_required("admin")
def update_user_role(user_id):
    role=request.form.get("role")
    if role not in ("student","organizer","admin") or user_id==session["user_id"]:
        flash("Invalid role change.","danger"); return redirect(url_for("admin_users"))
    flash("Role changes are disabled because changing a role requires a matching student/organizer profile.","warning")
    return redirect(url_for("admin_users"))


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html",code=403,message="You do not have permission to access this page."),403


@app.errorhandler(404)
def not_found(_):
    return render_template("error.html",code=404,message="The requested record or page was not found."),404


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html",code=400,message=getattr(error,"description","Invalid request.")),400


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG","0")=="1")
