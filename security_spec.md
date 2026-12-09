# Security Specification (`security_spec.md`)

## 1. Data Invariants & Access Model
- **Public Read-Only Educational Content**: `site_settings`, `notices`, `homeworks`, `gallery_items`, `merit_records`, and `merit_sheets` (plus their `students` subcollection) contain non-PII public school announcements, dynamic banners, Sanskrit quotes, and official student merit rolls (no mobile numbers, Aadhaar, DOB, addresses, or base64 photos are stored in Firestore). Visitors and students may `get` and `list` these public collections.
- **3-Role Zero-Trust Access Control (`admin` / `teacher` / `student`)**:
  - **Admin (`isAdmin()`)**: Verified bootstrapped super-admin (`pc379946@gmail.com` with `email_verified == true`), or an entry in `/admins/{uid}`, or a verified `/portal_users/{uid}` document with `role == 'admin' && status == 'approved'`. Admins have full control over `site_settings`, `notices`, `gallery_items`, `deployments`, `teacher_invites`, `portal_users`, `homeworks`, `merit_records`, and `merit_sheets`.
  - **Approved Teacher (`isApprovedTeacher()`)**: Verified signed-in user whose `/portal_users/{uid}` document has `role == 'teacher' && status == 'approved'`. Approved teachers may create/update/delete `merit_sheets`, `merit_sheets/{sheetId}/students`, `merit_records`, and `homeworks`. Teachers CANNOT modify `site_settings`, `notices`, `gallery_items`, `deployments`, `admins`, `teacher_invites`, or other users' `portal_users` records.
  - **Student (`role == 'student'`)**: Can create and read only their own `/portal_users/{uid}` profile and update only safe profile fields (`fullName`, `studentClass`, `rollNo`, `updatedAt`). Students have ZERO write access to any school or merit collection.
- **Zero Privilege Escalation on Registration (`/portal_users/{uid}`)**:
  - Users can NEVER self-assign `role == 'admin'`.
  - Users registering as `teacher` MUST either set `status == 'pending'` (waiting for Admin Approval) OR supply an `inviteCodeUsed` that matches an active document in `/teacher_invites/{codeId}` (verified server-side by Firestore rules using `exists()` and `get()`, while `/teacher_invites` itself is strictly unreadable to non-admins).
  - PII Isolation: `/portal_users/{uid}` contains `email`; `get` is strictly restricted to `request.auth.uid == uid || isAdmin()`, and `list` is restricted to `isAdmin()` only.
- **Strict Key & Size Enforcement**: Every write enforces `hasAll` and `hasOnly` key allowlists, string length boundaries matching `firebase-blueprint.json`, bounded arrays (`subjects` 1..20) and maps (`marks`/`theoryMarks`/`oralMarks` <= 25), `isValidId()` regex validation on document IDs, immutable creation fields (`createdAt`, `authorUid`, `deployedByUid`, `sheetId`, `uid`, `email`), and server timestamp verification (`request.time`).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unverified Admin Email Spoof**: `{ "email": "pc379946@gmail.com", "email_verified": false }` attempting to create a notice or admin profile -> `PERMISSION_DENIED`.
2. **Self-Assigned Admin Escalation**: Regular user creating `/portal_users/{theirUid}` with `{ role: "admin", status: "approved" }` -> `PERMISSION_DENIED`.
3. **Self-Approved Teacher Without Invite Code**: Regular user creating `/portal_users/{theirUid}` with `{ role: "teacher", status: "approved", inviteCodeUsed: "FAKE-CODE" }` -> `PERMISSION_DENIED` via server-side `/teacher_invites/{code}` verification.
4. **Role Tampering on Profile Update**: Student updating `/portal_users/{theirUid}` to `{ role: "teacher" }` or `{ status: "approved" }` -> `PERMISSION_DENIED` via `affectedKeys().hasOnly()`.
5. **PII Scraping on `/portal_users`**: Non-admin calling `list` or `get` on another user's `/portal_users/{otherUid}` -> `PERMISSION_DENIED`.
6. **Teacher Invite Code Enumeration**: Non-admin attempting `get` or `list` on `/teacher_invites` -> `PERMISSION_DENIED`.
7. **Pending or Blocked Teacher Writing Merit Sheet**: User with `role: "teacher", status: "pending"` attempting to write `/merit_sheets/{id}` -> `PERMISSION_DENIED`.
8. **Student Writing Merit Sheet or Notice**: Verified student attempting to create `/merit_sheets/{id}` or `/notices/{id}` -> `PERMISSION_DENIED`.
9. **Teacher Modifying School CMS Settings or Notices**: Approved teacher attempting to update `/site_settings/main` or `/notices/{id}` -> `PERMISSION_DENIED` (Admin-only).
10. **Shadow Field Injection & Oversized String DoS**: Adding extra field `{ isSuperVerified: true }` or 5,000-char string -> `PERMISSION_DENIED` via `hasOnly()` and `.size()`.
11. **Client Timestamp Forgery / Immutable Field Mutation**: Supplying past `createdAt` or changing `uid`/`email`/`createdAt`/`sheetId` on update -> `PERMISSION_DENIED`.
12. **Orphan Student Record Creation**: Creating `/merit_sheets/nonexistent/students/s1` without parent sheet existing after batch -> `PERMISSION_DENIED` via `existsAfter()`.

## Online Admission Applications (`/admission_applications/{appId}`)
- **PII Isolation**: Contains Aadhar, WhatsApp mobile, email, parent income, and home address. `get` and `list` are strictly restricted to `isStaffOrAdmin()`. Unauthenticated users and students cannot read or list any applications.
- **Public Validated Submission**: `allow create` permits public online admission submissions ONLY when `isValidId(appId)`, `isValidAdmissionApplication(incoming(), appId)`, `formFeeAmount == 100`, `praveshank == ''`, `applicationStatus == 'Pending'`, `officeRemarks == ''`, `feeStatus in ['Pay at Counter', 'Pending Verification']`, and `createdAt == request.time`.
- **Adversarial Payloads Blocked**:
  - Public caller submitting `feeStatus: 'Paid'` or `applicationStatus: 'Approved'` or `formFeeAmount: 0` -> DENIED.
  - Unauthenticated or student caller attempting `get` or `list` on `/admission_applications` -> DENIED.
  - Non-admin attempting `delete` -> DENIED.
