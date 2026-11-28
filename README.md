### `Overview`

- You choose the files, set a password, and the browser hands you a new .html file that carries the encrypted data and the code needed to open it.
- Whoever receives that page needs only a current browser and the password. Nothing is uploaded, there is no server, and the page works offline.

<img width="875" height="627" alt="lacrefrontend" src="https://github.com/user-attachments/assets/618d6eb3-ae44-4a3d-8692-5edbf9cb954d" />
<img width="350" height="206" alt="lacrefront" src="https://github.com/user-attachments/assets/7c521da1-2e65-447f-be28-9f08461288a0" />


### `Using it`

- Open `lacre.html` in a browser, drop files onto the page or pick them, and type a password of at least 12 characters twice.
- Seal and download produces a file named ***lacre-YYYYMMDD-HHMMSS.html.*** The timestamp is used on purpose so that the download name never reveals what's inside.
- A sealed page can also seal new files, and the result holds only the new content.
- A total of 100 MB and 1,000 files per page is the limit. I chose that ceiling to keep well clear of browser memory and string length limits, because the ciphertext is embedded as base64 and grows by about a third.
  
- A Content Security Policy in the page allows only its own script and stylesheet, pinned by SHA-256 hash, and blocks network requests, form submissions, eval and any injected script.
- New vaults are built from a pristine copy of the page captured at load time, so the policy and code carry over unchanged. Errors shown to the user are plain sentences.
- The console receives only a short event code and the error type, never passwords, file names or contents.

- ### `Editing and building`

- `lacre.html` is the finished file and needs no build step to use.
- Changes belong in `lacre.src.html`, whose CSP contains placeholders instead of hashes. After editing, regenerate the page with Python 3:

        python build.py

- With no arguments, the script reads `lacre.src.html` from its own folder and writes lacre.html next to it. Paths can also be passed explicitly as python build.py `source.html` `output.html`.
- If the hashes don't match the code, the browser refuses to run the script, so skipping this step leaves a page that does nothing.

### `Tests`

- test_lacre.py drives a headless Chromium through Playwright and needs it installed first:

        pip install playwright
        python -m playwright install chromium
        python test_lacre.py lacre.html test-output

- So far the suite runs only in Chromium. Firefox and Safari implement the same Web Crypto APIs and should behave identically, but I haven't tested them.
