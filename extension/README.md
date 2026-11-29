# SafeShield browser extension (Chrome)

## Gmail: every email you open is checked

Open an email in Gmail and a SafeShield card appears at the right of the tab:
- the class (Safe, Suspicious or Potentially fraudulent)
- the risk score out of 100, and the level
- up to three reasons
- what to do
- a link to the full result

The **×** tucks the card into a tab on the edge of the window. Click the tab to bring the card back.

The extension reads the email the way Gmail's **Show original** does, so the check also gets the receiving mail
server's records (DMARC, DKIM, SPF). With those records the sender check can confirm a real bank, or catch a forged one.
If the original can't be read, the email is built from what is on screen, and the card says so.

The email goes only to your SafeShield server (http://localhost:8010 by default), never to anyone else. When you're
signed in to the dashboard, the checks appear in **My results**.

Options (right-click the toolbar icon, then **Options**):
- the server and dashboard addresses
- turning automatic checks off
- also opening the email's links on the server and comparing them with public sources. This is slower, and it is
  off by default.

## Right-click checks

Right-click a link or selected text on any page and choose **Check with SafeShield**. You can also click the
toolbar icon to paste something.

## Install

1. Start SafeShield (START_AI_VERSION.cmd), so the API is on port 8010 and the dashboard on port 5183.
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose this `extension` folder.
3. Reload any open Gmail tab.

## Limits

- **What it sees:** it reads the email you open. It doesn't scan your inbox in the background.
- **Gmail's page layout:** it relies on how Gmail lays out its page. If Gmail changes that, the card may stop
  appearing until the selectors in `gmail.js` are updated.
