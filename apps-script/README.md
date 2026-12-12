# WingMan push server (Google Apps Script)

Runs on your Google account (free). It receives your upcoming flights from the app, checks live status every 10 minutes and sends Web Push alerts to your phone.

1. Go to script.google.com → **New project**. Name it `WingMan push`.
2. Delete the sample code, paste all of `Code.gs`, and save.
3. In the function dropdown pick **setup** and click **Run**. Approve the permissions (Google may show "unverified app": Advanced → Go to WingMan push). This creates the 10-minute timer and your push keys.
4. **Deploy → New deployment → Web app.** Execute as: **Me**. Who has access: **Anyone**. Deploy and copy the web app URL (ends in `/exec`).
5. In WingMan: Settings → Push alerts → paste the URL → **Turn on push alerts**. Open WingMan from the Home Screen icon (iOS 16.4 or later).

If you change the code later: Deploy → Manage deployments → edit → New version.

## Always signed in (sync key)

Browser Google sign-ins expire after about an hour. The bridge avoids them: the web app runs as you and does the Drive/Sheets work.

1. Replace Code.gs with the latest version.
2. Run `setup` (or `showSyncKey`) once and approve the new Drive and Sheets permissions. The sync key appears in the log.
3. Deploy > Manage deployments > Edit > New version (keeps the same URL).
4. In WingMan: Settings > Google and backup > paste the sync key > Connect.

## Family view

After updating Code.gs and deploying a New version, open WingMan > Settings > Family view > Start sharing. The link is the web app URL plus a private token. Anyone with the link sees your upcoming flights, live (the 10-minute trigger keeps delay and gate current even when the app is closed). Stop sharing deletes the token.

## FlightAware live data for alerts (optional, recommended)

With a FlightAware AeroAPI key, the 10-minute alert checks use FlightAware instead of the AeroDataBox key from the app. FlightAware's Personal plan includes up to US$5 of free use a month, and each check costs US$0.005, so about 1,000 checks. A trip of four flights uses about 350. The script stops at 900 checks a month to stay inside the free amount. The app keeps using AeroDataBox for search, airport boards and boarding passes, and stops checking flights itself while the alert server is watching them (it still checks every 30 minutes in the air for the map).

1. Replace Code.gs with the latest version and save.
2. Project Settings (gear icon on the left) > Script Properties > **Add script property**. Property: `AEROAPI_KEY`. Value: your AeroAPI key. **Save script properties**.
3. Deploy > Manage deployments > Edit (pencil) > Version: **New version** > Deploy. The web app URL stays the same.
4. Optional: pick **showFlightAwareUsage** in the function dropdown and click **Run** to see this month's checks.

To go back to AeroDataBox, delete the `AEROAPI_KEY` property.
