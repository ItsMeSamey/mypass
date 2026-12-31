# MyPass vault controls

| Task | Desktop | Android |
| --- | --- | --- |
| Queue a new login | Save a login while locked | Add login while locked |
| Move to Trash | Select rows, then Delete or right-click | Hold a row, tap more rows, then confirm |
| Compare logins | Settings > Review duplicate logins | Logins > Review duplicates |
| Recover an item | Trash > Restore | Trash > Restore |
| Add a file | Open a secure note and attach a file | Files > Attach file > choose a secure note |
| Add a barcode | + > New barcode | Barcodes > Add barcode > Scan barcode or Read from images |

- On desktop, use **+** in the list header to add a login, secure note, barcode, card, identity or authenticator. **Ctrl+N** opens a new login. Creation is unavailable in Trash.
- After enrollment, a locked vault accepts new logins only. The app encrypts them locally until the next successful unlock. Existing entries stay inaccessible.
- Desktop hides selected rows while saving to Trash. If a write fails, check which rows returned. Saved changes stay local while offline and sync after reconnection.
- Duplicate review checks the primary hostname, exact username and exact nonempty password locally. It ignores paths, queries and a leading `www.` label. Other subdomains stay distinct. Archived, trashed, conflicted and password-reprompt items are excluded. Check notes, passkeys, other sites and codes before removing a copy.
- Trash has no expiry. The optional 30-day view hides older entries on that device. Turn it off to see them. Trash and revision history count toward vault size.
- Archive works across categories. Authenticator includes logins with a code and standalone authenticators. Files lists notes with attachments.
- Attachments are limited to 1 MiB each and share the 3 MiB sync snapshot budget. Encoding and existing history consume space. Files on notes requiring another password prompt are unsupported.
- Barcodes support static QR Code, Code 128 and EAN-13. A changing Wallet code cannot be reproduced from a single image.
- Fetch site icons defaults to on. It contacts login sites directly over HTTPS. Turn it off in Settings to prevent these requests. The app caches icons privately for seven days.

## Android sign-in and editing

- **Settings > Set up autofill** opens Android autofill settings. For a supported native app, save a login without a website. Unlock, choose the login and check the app package and signer before confirming. This path requires a single tagged username and password pair. It excludes browser forms and WebViews.
- **Settings > Set up passkeys** opens Android Credential Manager. [Android passkeys](android/passkeys/README.md) require Android 14 or newer and fresh strong biometric verification. Supported callers include verified native apps and stable Chrome. Choose the vault for a passkey that can sync via [MySync](Centeral.md). Device-only keys stay in Android Keystore and may be lost on uninstall or biometric changes.
- To rename a standalone authenticator, open it, tap **Edit authenticator**, change the service or account and leave **Setup key** blank. Changing the key or code settings requires confirmation. To link a code to a login, use **Authenticator > Add authenticator > Add to existing login**. Choose the login and scan a QR code, read an image or paste the setup key. You can also scan first. On **Review codes** for a single account, tap the key icon to attach it to an existing login. Confirm any replacement before you save.
- Edit supported imported fields together. A protected item requires a fresh password check. Leaving a masked replacement blank keeps its current value. Passkeys remain read-only in the editor.

## Android scanning

- Pinch the camera preview to zoom. Use a second screen or a locally selected image when the code is on the same phone.
- In Google Authenticator choose Transfer accounts > Export accounts. In MyPass choose Authenticator > Add authenticator > Scan QR code. Scan each page, review the selected accounts and tap Add selected. Matching standalone account names start unchecked. Only supported time-based codes transfer.
- Keep setup codes private. Verify each imported code before removing anything from the original app.
- For Wallet, use Barcodes > Add barcode > Read from images to select up to 12 images. Enter a merchant name for each card you want to save. MyPass compares exact code values locally and skips repeated codes. You can also scan each supported static code with the camera. Dynamic tickets and NFC passes need the original app.
- The scanner reads the format from the code. For typed values MyPass suggests EAN-13 for valid 13-digit codes, Code 128 for short printable text, and QR for links, long text or Unicode. Use the three-dot menu to change the format. Editing preserves the existing format.
- MyPass uses a saved card name when the exact number matches. Recognized merchant names can use a site icon if site icons are enabled. Card numbers stay out of icon requests.

## Switching apps

Android keeps MyPass in Recents and hides vault contents from task previews. Android offers **Biometric unlock** and **Until screen lock** in Settings. Finish setup with a password unlock. Desktop editors keep drafts when switching windows. Vault locking still clears drafts and leaving a window masks revealed secrets.

## Android Control integration

Enable the MyPass provider in Control and approve its read permission. In MyPass, open duplicate review, filter the list and choose Share with Control. Keep the review open. Sharing expires after two minutes or on leaving the screen.

The read-only tool `list_duplicate_logins` accepts integer `offset`. Start at zero and use `next` until null. Each page has up to eight groups, with temporary group IDs, hostname, username and copy count. Group IDs change for each share. The tool has no arbitrary lookup, password test, export or delete command. Treat the returned domain and username as private data.

## Duplicate cleanup

Choose **Settings > Clean up duplicate logins** on Linux or **Logins > Review duplicates > Clean up duplicate logins** on Android. Cleanup also checks Trash when a matching live login exists. It favors a copy that preserves the other entry’s information, then the less specific site address. It can restore trashed copies with unique details. Conflicting details remain available for manual review. Cleanup never purges Trash.

For syncing changes across devices, see [MySync setup and limits](Centeral.md).
