# N-UCTP survey site

Online data-gathering instruments for a dissertation on neutrosophic university course timetabling.

The site is **password-protected**. This repository holds only:

- `index.html`: the sign-in page
- `vault.enc`: the survey itself, encrypted (AES-256-GCM, key from the password with PBKDF2-SHA256, 600,000 rounds)
- `tools/vault.mjs`: packs and unpacks the encrypted survey

Without the password, the survey cannot be opened or read.

## How it works

- The password unlocks the survey in the respondent's browser. Nothing is decrypted on a server.
- Answers saved on the respondent's device are encrypted with the same password.
- Answers sent to Google Sheets are encrypted before they leave the device. The receiving script accepts them only from someone who has the password, and it cannot read them.
- The researcher reads the answers with the **Researcher** page (link next to the version number): download each Sheet tab as CSV, open the files there, and save readable CSVs. Decryption happens in the browser.

## For the maintainer

Restore the sources into `src/` (never committed), edit, then pack again:

```bash
NUCTP_PW='the password' node tools/vault.mjs unpack
```

```bash
NUCTP_PW='the password' node tools/vault.mjs pack
```

`pack` also writes the matching sign-in check into `src/apps-script/Code.gs`. If that changes, paste the new `Code.gs` into Apps Script and deploy a new version.

Changing the password: delete `vault.enc` and pack with the new password. Answers already collected stay readable only with the old password.

## Publish with GitHub Pages

**Settings → Pages → Deploy from a branch → `main` / `(root)`**.
