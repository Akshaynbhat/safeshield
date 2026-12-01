# Deploy SafeShield online: API on Render, dashboard on Vercel

The browser only ever talks to Vercel. Vercel forwards `/api/*` to Render, so the dashboard and the API look like one
site: sign-in cookies work, and no cross-site settings are needed.

```text
browser ──https──> Vercel (dashboard, frontend/)  ──/api/*──>  Render (API, deploy/Dockerfile)
```

**No secret goes in the repository.** The Nemotron key and your admin address are typed into Render's dashboard.

## Choose a Render plan

| | Free | Standard (about $25 a month) |
|---|---|---|
| Memory | 512 MB | 2 GB |
| `FULL_MODELS` | `false` | `true` |
| What runs | Rules, the email, URL and website-page models, the sender check and Nemotron | Everything, including the trained message model |
| Message accuracy | Lower: a genuine message can read **Suspicious**, because the message model can't vouch for it | As measured in [EVALUATION_CURRENT.md](EVALUATION_CURRENT.md) |
| Accounts and history | **Lost on every restart**, and the free plan restarts after 15 idle minutes | Kept, with the 1 GB disk (about $0.25 a month) |
| First request after idle | About 1 minute | Immediate |

The free plan is fine for a short live demo. For judges using it over several days, use Standard with the disk.

## 1. Deploy the API on Render

1. Sign in at https://render.com with GitHub.
2. Click **New → Blueprint** and pick the `SafeShield` repository. Render reads `render.yaml`.
3. When asked, fill in the two secrets:
   - `CONTEXTUAL_AI_API_KEY`: your Nemotron key. Leave it empty to skip the AI reading.
   - `ADMIN_EMAIL` and `ADMIN_PASSWORD`: the administrator's sign-in address and a strong password (see below).
4. **For the Standard plan:** in `render.yaml`, change `plan: free` to `plan: standard`, set `FULL_MODELS` to `"true"`,
   and uncomment the `disk:` block. Do this before step 2, or change the same settings in Render's dashboard.
   The full build takes about 10 to 15 minutes, because it downloads about 1.5 GB of models.
5. Wait for **Live**, then open `https://<your-service>.onrender.com/health`. It should answer `{"status":"ok"}`.

## 2. Deploy the dashboard on Vercel

1. **If your Render address isn't** `https://safeshield-api-j5fd.onrender.com`, change both addresses in
   `frontend/vercel.json`, then commit and push.
2. Sign in at https://vercel.com with GitHub and click **Add New → Project**. Import `SafeShield`.
3. Leave **Root Directory** as it is: the `vercel.json` at the top of the repository builds `frontend/`. (If you set it to `frontend`, `frontend/vercel.json` is used instead; both forward `/api` to Render.)
4. Click **Deploy**. You get an address like `https://safeshield.vercel.app`.

## 3. Keep accounts and history across restarts (free)

Render's free plan wipes the database whenever it restarts or sleeps. To keep it, the server saves the database to a
**private Hugging Face dataset** every 15 seconds, and once more when it stops, then loads it back on every start
(`deploy/db_sync.py`). The database itself and its queries are unchanged.

1. At https://huggingface.co/settings/tokens, create a token with **Write** access.
2. In Render, open **safeshield-api → Environment** and add:

| Key | Value |
|---|---|
| `DB_SYNC_REPO` | `<your Hugging Face username>/safeshield-db`. It's created private on first start |
| `DB_SYNC_TOKEN` | the token from step 1 |

3. Click **Save, rebuild, and deploy**. The log says `db_sync: nothing saved yet` the first time, and
   `restored the saved database` after every later restart.

The dataset holds accounts (passwords only as hashes), checked messages and feedback, so keep it **private**.
Changes in the last few seconds before a hard stop can be lost.

## 4. The administrator account

In Render, open **safeshield-api → Environment** and set two secrets:

| Key | Value |
|---|---|
| `ADMIN_EMAIL` | the admin's sign-in address, for example `admin@safeshield.app`. It needn't be a real mailbox |
| `ADMIN_PASSWORD` | a strong password, at least 10 characters. Keep it to yourself |

Click **Save, rebuild, and deploy**. On every start the server creates that account if it's missing and makes it an
administrator; the log says `Administrator … created` or `already existed`. If an account with that address holds
another password, it is given `ADMIN_PASSWORD` and signed out everywhere. Because it's made on every start, it comes
back even after the free plan wipes the database. Sign in with it on the website. Nobody can sign up with
`ADMIN_EMAIL`.

Both settings are needed (since 1 December 2026). With `ADMIN_EMAIL` alone, no administrator role is granted: sign-up
checks no mailbox, so whoever signed that address up first would otherwise have become the administrator.

**Never** run `seed-demo-admin` on the online server: its password is public in this repository.

## What stays local

- **The Gmail extension** talks only to a server on your own computer (`localhost:8010`). Use it with a local copy;
  see the main [README](../README.md).
- **The Android app:** set its base URL to `https://<your-service>.onrender.com/`.

## Things to know

- **Rate limits.** Every visitor reaches the API through Render's proxy, so rate limits can count visitors together.
  That's fine for a demo. For heavy use, set `TRUSTED_PROXIES` to Render's proxy addresses, or `RATE_LIMITS=off`
  only for a closed demo.
- **Link checks.** The server opens links to check them, on Render, never on the user's device.
- **Updates.** Pushing to `main` redeploys both sites automatically.
