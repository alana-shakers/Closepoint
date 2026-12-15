# Closepoint

The CRM built for account managers. A Designspire Studio product.

This is **version 1 (sprint 1)**. It is a separate app from the QLD Dashboard, with no shared code, data or logins.

## What works in this version

- **Sign up and sign in.** Each business gets its own workspace, and one workspace can never see another's data.
- **Two-step login.** Optional, using an authenticator app.
- **Roles.**
  - Admin: sees everything and changes settings.
  - Manager: sees their own region, or everything if their region is National.
  - Rep: works on their own region's accounts and leads only.
  - These rules are checked on the server, not only hidden in the screens.
- **Overview.** Sales this month, live accounts, quiet accounts to win back, open new business, and a leaderboard.
- **Accounts dropdown.** New business, New accounts, Accounts, Reseller accounts, Incentives, Not selling and Archived.
- **New business.** List or board view. Click a stage to see only those leads. Setting a lead to **Won** makes it a new account.
- **Account panel.** Details, 6-month sales history, log an order, notes, and email and call buttons.
- **State dropdown.** National plus each state on its own. Admins can add regions.
- **Campaigns: HTML email builder.**
  - Four starting templates. Blocks for headings, text, buttons, images, dividers, spacing and sign-off.
  - Brand colours, logo and font. A live preview at computer and phone sizes, filled in with any account's details.
  - Merge fields, and an Unsubscribe link that is always included (Spam Act).
  - Output is table-based, inline-styled HTML. Copy it or download it.
- **Training portal.**
  - Admins build their own courses: modules with lesson text, a YouTube, Vimeo or Loom video, and a multiple-choice quiz. A score of 80% passes.
  - Everyone works through published courses and gets a printable certificate when they finish.
  - Managers see a team progress table.
- **Reports.** Management, account, quiet accounts, commission, new business and training reports, each downloadable as a PDF or an Excel file.
- **Business card scanning.** Reads the photo on the device (Tesseract.js, loaded on demand), fills in the details, and saves the card as a lead or an account.
- **Forgot password.** Sends a one-time 2-hour link through the GHL inbound webhook. Admins can also make a 7-day reset link for any team member.
- **Commission.** A default rate, a reseller rate, optional rates for each state, and a bonus per new account.
- **Settings.**
  - Getting started, accounts (add one, or import a CSV), team, regions, commission and alerts, security, and data.
  - Full data download and an audit log.
- **Sample data.** Fictional accounts and leads to explore with, loaded in one click.
- **Save to phone.** Add it to your home screen like an app.

- **Stripe sign-up and billing.** The website links to `/signup`, where people choose a plan and pay through Stripe Checkout.
  - 14-day trial with a card required. The trial cancels itself if no card is on file.
  - The workspace is created automatically after checkout, and the person is signed straight in.
  - Seat limits per plan. Admins manage cards, users and invoices from **Billing and plan**.
  - If a subscription ends, the workspace becomes read-only, but customers can still export their data.
- **Go High Level sign-ups (alternative to Stripe Checkout).** GHL takes the order and payment, then its workflows call Closepoint:
  - `POST /api/ghl/provision` creates the workspace and returns a one-time `/welcome` link, valid for 7 days, for the customer to set their password. If `GHL_INBOUND_WEBHOOK` is set, the link is also posted back to GHL.
  - `POST /api/ghl/status` with `active`, `past_due`, `cancelled` or `paused` changes access. Cancelled workspaces become read-only and team members are signed out.
  - Both calls need the header `x-closepoint-key` set to the `GHL_KEY` value.

Planned for sprint 2: bulk sending from Campaigns, one-click PDF reports, and business card scanning.

## Files

| File | What it is |
|---|---|
| `index.html` | The Closepoint website (served at /) |
| `app/index.html` | The app people use (served at /app/) |
| `terms.html`, `privacy.html`, `help.html` | Legal and help pages (/terms, /privacy, /help) |
| `welcome.html` | Set-password page for GHL sign-ups (served at /welcome) |
| `signup.html` | Plan picker and Stripe sign-up page (served at /signup) |
| `_worker.js` | The server: logins, permissions, saving data |
| `schema.sql` | Database tables |
| `wrangler.toml` | Cloudflare settings |
| `_headers` | Browser security headers |
| `manifest.webmanifest`, `icon*` | Phone app icon and name |

## Put it online (Cloudflare Worker + D1)

1. In Cloudflare, go to **Workers & Pages → Create → Import a repository** and choose this repo. Leave the deploy command as `npx wrangler deploy`.
2. Go to **Storage & Databases → D1 → Create** and name it `closepoint`. In its **Console**, paste the contents of `schema.sql` and click Execute.
3. Copy the database's **Database ID** into the `[[d1_databases]]` block in `wrangler.toml` and uncomment that block. Pushing the change redeploys the app.
4. Optional: add a custom domain, such as `app.closepoint.com.au`, under the Worker's **Settings → Domains & Routes**.

Secrets and settings go under the Worker's **Settings → Variables and secrets**.

### Go High Level settings

| Name | What |
|---|---|
| `GHL_KEY` | A long random password that GHL sends with each call. Encrypt it. |
| `GHL_INBOUND_WEBHOOK` | The URL of the GHL workflow's Inbound Webhook trigger |
| `SIGNUP_URL` | Your GHL order form address. The app's Create workspace link goes there. |

Once `GHL_KEY` is set, free sign-up is switched off automatically.

### Stripe settings (Pages → Settings → Variables and secrets)

| Name | What |
|---|---|
| `STRIPE_SECRET_KEY` | Secret key (sk_live_… or sk_test_…). Encrypt it. |
| `STRIPE_WEBHOOK_SECRET` | Signing secret from the webhook endpoint (whsec_…). Encrypt it. |
| `PRICE_STARTER_MONTHLY`, `PRICE_STARTER_ANNUAL` | Price ids (price_…) |
| `PRICE_TEAM_MONTHLY`, `PRICE_TEAM_ANNUAL` | Price ids, per user |
| `PRICE_NATIONAL_MONTHLY`, `PRICE_NATIONAL_ANNUAL` | Price ids, per user |
| `STRIPE_AUTOMATIC_TAX` | `true` to let Stripe Tax add GST |

- Webhook endpoint: `https://YOUR-DOMAIN/api/stripe/webhook`.
- Events to send: `checkout.session.completed`, `customer.subscription.updated` and `customer.subscription.deleted`.
- Once `STRIPE_SECRET_KEY` is set, free sign-up without a card is switched off automatically.

## Run it on your computer

```
wrangler d1 execute closepoint --local --file=schema.sql
wrangler pages dev .
```

Then open http://localhost:8788.

## Security notes

- Passwords are hashed with PBKDF2-SHA256 using 100,000 rounds and a unique salt for each user.
- Sessions are random 256-bit tokens that last 30 days. Changing a password signs out the user's other devices.
- After 8 wrong passwords in 15 minutes, sign-in is blocked for that email for 15 minutes.
- Every query is filtered by workspace. Users outside National can only save into their own region.
- Everything typed in is escaped before it is shown on screen. CSV exports guard against formula injection.
- Every sign-in and change is written to the audit log.
