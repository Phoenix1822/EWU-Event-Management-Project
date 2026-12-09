# Manual test checklist (run against your local XAMPP database)

Use separate student, organizer, and admin accounts. Test on a backup database first.

1. Authentication: register student and organizer; log in with correct/incorrect password; log out; confirm direct dashboard access redirects to login.
2. Role protection: student cannot open organizer/admin URLs; organizer cannot open admin approvals; organizer cannot edit another organizer's event.
3. Event CRUD: organizer creates a proposal; admin approves/rejects; organizer edits own event; admin edits event; delete an event without registrations; cancel an event with registrations.
4. Event discovery: browse published events; search by title/category/venue; confirm pending/rejected/cancelled events are not public.
5. Registration: student registers; duplicate registration is blocked; capacity limit is enforced; student cancels; cancelled student can register again if capacity remains.
6. Registration ownership: student A cannot cancel student B's registration by changing the URL ID.
7. Attendance: organizer opens own event participants; marks a registered participant present/absent; updates an existing attendance record; cannot mark cancelled registrations; cannot manage another organizer's event.
8. CSRF: submit a POST form normally; then try a POST without its `csrf_token` and confirm HTTP 400.
9. SQL injection/input validation: try quotes and SQL-like strings in search and text fields; confirm they are treated as data; try invalid IDs, empty titles, and capacity greater than venue capacity.
10. Integrity: confirm duplicate email/student number and duplicate student-event registration are rejected by the application/database.

Record the date, account role, test input, expected result, actual result, and pass/fail for the final report. Database-backed tests must be run on the user's XAMPP instance; this workspace does not contain a running copy of that database.
