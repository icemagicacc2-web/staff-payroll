# Staff payroll

One web app for the Accounts Department and all 17 outlets. It replaces the handwritten staff books:
outlets enter attendance, leave, week offs, half days, payments, advances and remarks, and Accounts
sees every entry live, checks the S-Ledger, approves each month and exports reports.

## How it is built

| Part | Where |
| --- | --- |
| Web app (one page, no build step) | `public/index.html` |
| Database tables, security rules and functions | `supabase/migrations/` |
| User management (create logins, reset passwords, deactivate) | `supabase/functions/admin-users/` |
| Automatic deployment | `.github/workflows/deploy-pages.yml` (GitHub Pages) or `netlify.toml` (Netlify) |

The backend is the Supabase project `staff-payroll` (ref `ulnfpqionngjlphehqah`, Mumbai region).
The page holds only the project's publishable key, which is meant to be public: every table has
Row Level Security, so what a login can read or change is decided in the database.

## Who can do what

- **Admin**: everything, including users.
- **Accounts**: all outlets, staff master and salaries, S-Ledger, opening balances, approve / return / reopen,
  payroll lock, reports, Excel and PDF export, activity history.
- **Outlet**: only its own outlet. Attendance (P, half day, week off), leave including date ranges,
  salary payments, advances and remarks, each switchable per login. Never sees salaries, balances or
  other outlets, and cannot change a month once it is submitted, approved or locked.

Outlets write only through database functions (`set_marks`, `save_payment`, `delete_payment`,
`submit_month`) that check the outlet, the month's status, the payroll lock and the login's permissions.
Every change is recorded in `audit_log` with who, when and what changed.

## Salary maths (same as the S-Ledger)

```
salary  = basic / 30 x (present + half days / 2 + week offs [+ 2 leave-allowed days])
balance = salary + extra + bonus + old balance - paid - debit
```

Old balance is last month's approved closing balance, or the imported S-Ledger balance, or a value
Accounts types in.

## Changing things

- **The app**: edit `public/index.html` and push to `main`. The workflow redeploys in about a minute.
- **The database**: add a new file in `supabase/migrations/` and apply it to the project
  (`supabase db push`, or the SQL editor in the Supabase dashboard). Never edit an applied migration.
- **The user function**: `supabase functions deploy admin-users`.

Logins are usernames; behind the scenes each is the Supabase Auth email `<username>@payroll.local`.
Passwords are set by an admin on the Users page and can be changed by each person from the Account button.

## Recommended Supabase settings

- Authentication → Sign In / Providers → turn off **Allow new users to sign up** (logins are created by an admin).
- Authentication → Passwords → turn on **leaked password protection** (paid plans).
- The free plan pauses a project after a week without use and has no automatic backups: use the
  app daily, and download the full backup from Setup regularly, or move to the Pro plan.
