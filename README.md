# CasePulse

CasePulse stores shared cases in Supabase. Viewers can read cases; admins and
the super admin can create, edit, and delete them. Open browsers refresh the
shared list approximately every 10 seconds.

## Accounts

Disable public sign-up under **Authentication > Sign In / Providers**. The
Supabase project owner creates accounts under **Authentication > Users**; new
accounts automatically receive viewer access. If public sign-up is enabled,
anyone who signs up can view all cases.

Admins and the super admin can grant or revoke viewer access through **Users**.
The super admin may appoint the first admin alone. Additional admins require
approval from both the super admin and an existing admin; each selects Admin
and clicks **Save**. Only the super admin can revoke an existing admin.
Supabase project access is separate from app roles. Never put a Supabase secret
or service-role key in the app.

## Database setup

For a new project, disable public sign-up first, then run `supabase-setup.sql`
and `supabase-cases-migration.sql` once each in the SQL editor. Create the first
account in Supabase Authentication, then run the following in the SQL editor,
substituting that account's actual UUID:

```sql
update public.jobpulse_members
set role = 'super_admin'
where user_id = 'ACCOUNT-UUID'
returning role;
```

Confirm that the query returns one row. Set the project URL and publishable key
in `index.html`. The SQL files do not create users or import browser-local jobs.
An admin can use CSV / JSON import if existing browser-local jobs must be migrated.
The database columns and import formats retain their original job names for
compatibility; the `notes` field contains the case description.

Run `case-access-test.sql` in the SQL editor to check viewer restrictions and
two-person admin approval. Its temporary fixtures are rolled back.

## Publishing

GitHub Pages currently deploys from `dev-deploy`. Changes must reach the
configured Pages branch and its deployment must finish before the public site
updates. The website may be cached for up to 10 minutes.
