# Browser extension

1. Start the API on port 8010 and the dashboard on port 5183.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and choose this `extension` folder.
4. Right-click a link or selected text, and choose **Check with TrustFeed**. Or click the toolbar icon to paste something.

Nothing goes to outside services until you click **Also check the live link**. The text or link does go to your local server.

Limits: it needs the local server. Cases are saved as signed out, so anyone signed out on that server can see them.
It was adapted from TrustFeed's extension and has not been loaded in a browser since this change.
