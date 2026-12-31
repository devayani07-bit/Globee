# PhishShield · Globee

[Open the browser workspace](https://devayani07-bit.github.io/Globee/)

PhishShield scores URL patterns. A low score does not establish safety. A high score is a reason to investigate. Never paste a live password reset link, session token, confidential message or private hostname into a public demo.

## Browser workspace

- **URL Scanner** explains the 12 weighted indicators. The default thresholds are 30 and 60. The PayPal example uses a reserved domain and scores 70. Old scans retain their original classification.
- **Scan Tools** imports up to 200 distinct addresses from text or a CSV with a URL column. PNG and JPEG QR codes must contain HTTP or HTTPS links. Email review checks plain text, limited sender fields and up to 25 unique web links. It cannot authenticate a sender or inspect attachments.
- **Investigations** shows flagged items. Select an incident to resolve it, reopen it or record a suspected false positive. The bell and open count update with local history. Select a bar in Analytics for a daily breakdown.
- **Reports** supports rolling 24-hour, 7-day and 30-day periods. Use Print / Save PDF to select a PDF destination. CSV contains the full selected log. Summary exports include the ten latest entries.
- **Experimental model** trains Bernoulli naive Bayes on the 12 binary indicators with equal class priors and Laplace smoothing. Provide a UTF-8 CSV headed `url,label` with one hostname per row, labels `phishing` and `benign`, at least 10 examples per class and at most 5,000 total. Use independently verified data. Evaluate on separate domains before relying on results. The minimum is for testing the workflow only. Model output never overrides the score. This optional model is separate from the bundled classifier.

History including URLs and local decisions is shared by anyone using this browser profile on this origin. Use Settings to clear history and Scan Tools to remove model counts separately. Private browsing may limit persistence. Team sign-out does not erase browser history. Static mode loads fonts, Lucide and jsQR from external services. The scanner does not load submitted web pages. On Render, users can request online checks as described below.

## Optional team server

The public Pages site has no account server. The Node server serves the same interface with a same-origin API. Use [first-time registration](https://phishshield-team.onrender.com/#register) or [team sign-in](https://phishshield-team.onrender.com/#team). Team controls appear under Investigations. Registration requires an invitation and authenticator setup. Users explicitly share a hostname and client-reported score. Analysts review all shared cases. Admins can also see the last 100 audit events. Role changes use the server console. The log has a 90-day TTL. The server does not automatically sync private history.

Use Node 24 and MongoDB 7 or newer. From the repository root run `npm ci --ignore-scripts`. Create a local ignored file named `.env` with these entries, substituting independent random secrets. Generate each with a separate run of `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.

```dotenv
MONGODB_URI=mongodb://127.0.0.1:27017/phishshield
SESSION_SECRET=<random session secret>
OTP_KEY=<64 hexadecimal characters>
INVITE_CODE=<private invitation code>
ORIGIN=http://localhost:5000
```

Start MongoDB and run `node --env-file=.env backend/server.mjs`. Open http://localhost:5000 and go to Investigations → Create account with invitation. Enter the private invitation code, add the time-based key to your authenticator and complete registration within five minutes. Use lowercase usernames. Protect the OTP key and database backups. There is no self-service account recovery. To grant an existing user a role, run `node --env-file=.env backend/server.mjs role username analyst` with user, analyst or admin as the last argument. Verify the username before changing access.

For hosted use, configure render.yaml with a dedicated MongoDB database credential, an independently generated OTP_KEY and an invitation code. Keep all secrets in hosting settings. Set ORIGIN to the exact public HTTPS origin without a trailing slash for custom domains. Only enable ONE_PROXY behind one trusted reverse proxy. Keep the server on one instance with the included in-memory rate limiter. Use shared rate limits before scaling. Review data retention, access controls and provider terms before organizational use.

Optionally set VT_KEY on the server for VirusTotal domain reports. Only click the lookup button for a public hostname you are authorized to disclose. The service sends the hostname to VirusTotal and requests the last known report. Domain age and observed certificate dates can be missing or outdated. This check does not perform a live TLS handshake or verify trust chains. A successful response never changes the local risk score.

## Verification

Run `npm test` for the browser logic. For integration tests set TEST_MONGO to a disposable MongoDB database. Tests write sample users and cases. The GitHub checks workflow uses a temporary MongoDB service and runs the production dependency audit. GitHub Pages publishes the static files separately. The backend requires its own deployment.


## Bundled classifier and online evidence

The bundled logistic regression model uses 14 URL features. Training source: Prasad, A. and Chandra, S. (2024), [PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), UCI, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The training script extracts URL features, reverses the original binary labels and exports learned coefficients only. Run `python training/train.py path/to/dataset.zip` with Python 3.11+, NumPy and scikit-learn 1.8. The decision rule caps path keyword influence. Training used 188,212 samples. The 47,583-example hostname-grouped development split yielded 84.46% precision and 51.46% recall for phishing. The split informed tuning, so this is not independent validation or a measure of live accuracy. The model misses threats and can flag legitimate domains. Its output is advisory.

On the Render service, **Check domain, TLS & feed** sends a hostname and SHA-256 URL fingerprint without its fragment to the server. Treat the fingerprint as potentially identifiable. The server requests registration records from the registry selected through IANA RDAP, verifies a TLS handshake on public IPv4 port 443 and compares the fingerprint with [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active links file 1 cached for up to one hour. Only a matching URL increases the rule score to 100. Domain age is registration age, not website age. Certificates do not prove legitimacy. Coverage and provider availability vary. The optional VirusTotal integration is separate. First-party scan alerts are immediate. Shared cases refresh every 30 seconds in visible signed-in tabs.
