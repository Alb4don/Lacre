import json
import os
import random
import re
import sys
import unicodedata
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(sys.argv[1]).resolve()
WORK = Path(sys.argv[2]).resolve()
WORK.mkdir(parents=True, exist_ok=True)
PASSWORD = "correct horse battery staple"
results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    print(("PASS " if condition else "FAIL ") + name + (f"  [{detail}]" if detail and not condition else ""))


def make_inputs():
    rnd = random.Random(1337)
    files = {
        "notes.txt": "Segredo: reunião às 9h ✓\n".encode("utf-8") * 50,
        "blob.bin": bytes(rnd.getrandbits(8) for _ in range(3 * 1024 * 1024 + 7)),
        "empty.dat": b"",
        "page.html": b"<script>alert(1)</script>",
    }
    paths = []
    for name, data in files.items():
        p = WORK / "in" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        paths.append(p)
    return files, paths


def watch(page):
    errors = []
    page.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
    page.on("console", lambda m: errors.append("console: " + m.text) if m.type == "error" else None)
    return errors


def seal(page, paths, password, confirm=None):
    page.set_input_files("#file-input", [str(p) for p in paths])
    page.fill("#seal-password", password)
    page.fill("#seal-confirm", password if confirm is None else confirm)
    with page.expect_download(timeout=60000) as info:
        page.click("#seal-submit")
    return info.value


def open_vault(context, path):
    page = context.new_page()
    errors = watch(page)
    page.goto(path.as_uri())
    return page, errors


def unseal(page, password):
    page.fill("#open-password", password)
    page.click("#open-submit")
    for _ in range(600):
        if page.is_enabled("#open-submit") and page.text_content("#open-status") != "Checking the password. This takes a moment.":
            return
        page.wait_for_timeout(100)
    raise TimeoutError("unseal did not finish")


def write_variant(source, target, mutate):
    html = source.read_text(encoding="utf-8")
    match = re.search(r'(<script id="lacre-payload" type="application/json">)(.*?)(</script>)', html, flags=re.S)
    new_payload = mutate(match.group(2))
    target.write_text(html[: match.start(2)] + new_payload + html[match.end(2):], encoding="utf-8")
    return target


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    context = browser.new_context(accept_downloads=True)

    page = context.new_page()
    errors = watch(page)
    page.goto(ROOT.as_uri())
    check("fresh page: no errors or CSP violations", not errors, "; ".join(errors))
    check("fresh page: open panel hidden", page.is_hidden("#open-panel"))
    check("fresh page: seal panel expanded", page.evaluate("document.getElementById('seal-panel').open"))
    check("fresh page: script ran (no unsupported notice)", page.is_hidden("#unsupported"))

    page.click("#seal-submit")
    check("validation: no files", "at least one file" in page.text_content("#seal-status"))
    files, paths = make_inputs()
    page.set_input_files("#file-input", [str(p) for p in paths])
    page.fill("#seal-password", "short")
    page.click("#seal-submit")
    check("validation: short password", "at least 12" in page.text_content("#seal-status"))
    page.fill("#seal-password", PASSWORD)
    page.fill("#seal-confirm", PASSWORD + "x")
    page.click("#seal-submit")
    check("validation: mismatch", "don’t match" in page.text_content("#seal-status"))
    page.set_input_files("#file-input", [str(p) for p in paths])
    check("dedupe: re-adding same files keeps 4", page.locator("#seal-files li").count() == 4)
    page.locator("#seal-files li").last.locator("button").click()
    check("remove: file removed", page.locator("#seal-files li").count() == 3)
    page.set_input_files("#file-input", [])

    download = seal(page, paths, PASSWORD)
    vault = WORK / "vault.html"
    download.save_as(vault)
    check("download name has no plaintext filename", re.fullmatch(r"lacre-\d{8}-\d{6}\.html", download.suggested_filename), download.suggested_filename)
    check("seal success message", "Sealed 4 files" in page.text_content("#seal-status"))
    check("passwords cleared after sealing", page.input_value("#seal-password") == "" and page.input_value("#seal-confirm") == "")
    check("seal: no errors", not errors, "; ".join(errors))

    vault_text = vault.read_text(encoding="utf-8")
    for leaked in ["notes.txt", "blob.bin", "Segredo", "application/octet-stream\"", "text/plain"]:
        check(f"no plaintext leak: {leaked}", leaked not in vault_text)
    payload = json.loads(re.search(r'<script id="lacre-payload" type="application/json">(.*?)</script>', vault_text, re.S).group(1))
    check("payload header fields", payload["v"] == 1 and payload["kdf"] == "PBKDF2-SHA256" and payload["it"] == 600000)
    check("CSP preserved in vault", "script-src 'sha256-" in vault_text)

    vpage, verrors = open_vault(context, vault)
    check("vault: script runs under CSP", vpage.is_visible("#open-panel"), "; ".join(verrors))
    check("vault: seal panel collapsed", not vpage.evaluate("document.getElementById('seal-panel').open"))
    unseal(vpage, "wrong password here")
    status = vpage.text_content("#open-status")
    check("wrong password: friendly message", "didn’t work" in status, status)
    check("wrong password: no internals", not re.search(r"OperationError|Error:|stack|:\d+:\d+|undefined", status), status)

    unseal(vpage, PASSWORD)
    check("correct password: result shown", vpage.is_visible("#open-result"))
    names = vpage.locator("#open-files .file-name").all_text_contents()
    check("unsealed file names", names == ["notes.txt", "blob.bin", "empty.dat", "page.html"], str(names))
    for i, name in enumerate(names):
        with vpage.expect_download() as info:
            vpage.locator("#open-files li").nth(i).locator("button").click()
        d = info.value
        target = WORK / "out" / d.suggested_filename
        target.parent.mkdir(parents=True, exist_ok=True)
        d.save_as(target)
        check(f"roundtrip bytes: {name}", target.read_bytes() == files[name])
        check(f"roundtrip name: {name}", d.suggested_filename == name, d.suggested_filename)
    check("html entry did not execute (no dialog / still on vault)", vpage.url == vault.as_uri())
    vpage.click("#lock-again")
    check("lock again hides contents", vpage.is_hidden("#open-result") and vpage.locator("#open-files li").count() == 0)
    check("vault: no errors", not verrors, "; ".join(verrors))

    vpage.click("#seal-title")
    extra = WORK / "in2" / "second.txt"
    extra.parent.mkdir(exist_ok=True)
    extra.write_bytes(b"second generation")
    d2 = seal(vpage, [extra], "another long passphrase")
    vault2 = WORK / "vault2.html"
    d2.save_as(vault2)
    v2, v2err = open_vault(context, vault2)
    unseal(v2, "another long passphrase")
    check("re-seal from vault: only new content", v2.locator("#open-files .file-name").all_text_contents() == ["second.txt"])
    check("re-seal from vault: no errors", not v2err, "; ".join(v2err))
    check("re-seal output size sane", vault2.stat().st_size < 60000, str(vault2.stat().st_size))

    def flip_cipher(p):
        d = json.loads(p)
        c = list(d["c"])
        c[40] = "A" if c[40] != "A" else "B"
        d["c"] = "".join(c)
        return json.dumps(d)

    def bump_it(p):
        d = json.loads(p)
        d["it"] = 600001
        return json.dumps(d)

    for label, mutate, expect in [
        ("tampered ciphertext", flip_cipher, "didn’t work"),
        ("tampered iterations (AAD)", bump_it, "didn’t work"),
    ]:
        path = write_variant(vault, WORK / f"{label.replace(' ', '_')}.html", mutate)
        tp, terr = open_vault(context, path)
        unseal(tp, PASSWORD)
        check(f"{label}: rejected", expect in tp.text_content("#open-status") and tp.is_hidden("#open-result"))
        check(f"{label}: no uncaught errors", not terr, "; ".join(terr))
        tp.close()

    base = json.loads(payload_text := re.search(r'<script id="lacre-payload" type="application/json">(.*?)</script>', vault2.read_text(encoding="utf-8"), re.S).group(1))
    rnd = random.Random(7)
    fuzz_cases = [
        "{", "null", "[]", "1", '"x"', "{}",
        json.dumps({**base, "v": 2}),
        json.dumps({**base, "it": 1}),
        json.dumps({**base, "it": 10 ** 12}),
        json.dumps({**base, "it": "600000"}),
        json.dumps({**base, "salt": "!!!!"}),
        json.dumps({**base, "salt": "AAAA"}),
        json.dumps({**base, "iv": base["salt"]}),
        json.dumps({**base, "c": ""}),
        json.dumps({**base, "c": "AAA"}),
        json.dumps({**base, "c": "####" * 10}),
        json.dumps({**base, "kdf": "SHA-256"}),
    ]
    alphabet = "{}[]\":,0123456789abcdefABCDEF+/=vitcsalkdf \\u"
    for _ in range(25):
        fuzz_cases.append("".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 200))))
    for _ in range(15):
        d = dict(base)
        key = rnd.choice(list(d))
        d[key] = rnd.choice([None, True, -1, 3.5, "", "A" * rnd.randint(1, 64), [], {}])
        fuzz_cases.append(json.dumps(d))
    fuzz_ok = True
    fuzz_detail = ""
    fpage = context.new_page()
    ferr = watch(fpage)
    for i, case in enumerate(fuzz_cases):
        path = write_variant(vault2, WORK / "fuzz.html", lambda _p, c=case: c.replace("</", "<\\/"))
        fpage.goto(path.as_uri())
        damaged = fpage.is_visible("#damaged")
        opened = fpage.is_visible("#open-panel")
        if opened:
            unseal(fpage, "another long passphrase")
            st = fpage.text_content("#open-status")
            if fpage.is_visible("#open-result") and case != payload_text:
                if json.loads(case) != base:
                    fuzz_ok = False
                    fuzz_detail = f"case {i} unexpectedly opened"
            if re.search(r"Error:|stack|undefined|null", st):
                fuzz_ok = False
                fuzz_detail = f"case {i} leaked: {st}"
        elif not damaged:
            fuzz_ok = False
            fuzz_detail = f"case {i}: neither damaged nor openable"
    pageerrors = [e for e in ferr if e.startswith("pageerror")]
    check(f"fuzz {len(fuzz_cases)} payloads: handled safely", fuzz_ok, fuzz_detail)
    check("fuzz: no uncaught exceptions", not pageerrors, "; ".join(pageerrors[:3]))

    nfc = unicodedata.normalize("NFC", "pão de açúcar café 2026")
    nfd = unicodedata.normalize("NFD", nfc)
    page.goto(ROOT.as_uri())
    d3 = seal(page, [paths[0]], nfc)
    v3path = WORK / "vault3.html"
    d3.save_as(v3path)
    v3, _ = open_vault(context, v3path)
    unseal(v3, nfd)
    check("unicode NFC/NFD passwords interoperate", v3.is_visible("#open-result"))

    fb = browser.new_context(accept_downloads=True)
    fb.add_init_script("delete Uint8Array.prototype.toBase64; delete Uint8Array.fromBase64;")
    fbpage = fb.new_page()
    fberr = watch(fbpage)
    fbpage.goto(ROOT.as_uri())
    native = fbpage.evaluate("typeof Uint8Array.prototype.toBase64")
    d4 = seal(fbpage, [paths[1]], PASSWORD)
    v4path = WORK / "vault4.html"
    d4.save_as(v4path)
    v4, _ = open_vault(context, v4path)
    unseal(v4, PASSWORD)
    with v4.expect_download() as info:
        v4.locator("#open-files li button").first.click()
    out4 = WORK / "out4.bin"
    info.value.save_as(out4)
    check(f"fallback base64 encoder interoperates with native (fallback active: {native == 'undefined'})", out4.read_bytes() == files["blob.bin"])
    fbv = fb.new_page()
    fbv.goto(vault.as_uri())
    unseal(fbv, PASSWORD)
    check("fallback base64 decoder opens native-encoded vault", fbv.is_visible("#open-result"))
    check("fallback: no errors", not fberr, "; ".join(fberr))

    for scheme in ["light", "dark"]:
        for width, height in [(375, 812), (1280, 900)]:
            ctx = browser.new_context(viewport={"width": width, "height": height}, color_scheme=scheme)
            sp = ctx.new_page()
            sp.goto(ROOT.as_uri())
            sp.set_input_files("#file-input", [str(p) for p in paths])
            sp.fill("#seal-password", "abc")
            overflow = sp.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
            check(f"no horizontal overflow {scheme} {width}px", not overflow)
            sp.screenshot(path=str(WORK / f"shot-seal-{scheme}-{width}.png"), full_page=True)
            vp = ctx.new_page()
            vp.goto(vault.as_uri())
            clipped = vp.evaluate("""(() => {
                const sheet = document.querySelector('.sheet').getBoundingClientRect();
                return Array.from(document.querySelectorAll('.sheet input, .sheet button, .sheet label'))
                    .filter((el) => el.offsetParent !== null)
                    .filter((el) => el.getBoundingClientRect().right > sheet.right + 0.5)
                    .map((el) => el.id || el.className);
            })()""")
            check(f"vault controls inside sheet {scheme} {width}px", not clipped, str(clipped))
            sp_clipped = sp.evaluate("""(() => {
                const sheet = document.querySelector('.sheet').getBoundingClientRect();
                return Array.from(document.querySelectorAll('.sheet input:not([type=file]), .sheet button, .sheet label'))
                    .filter((el) => el.offsetParent !== null)
                    .filter((el) => el.getBoundingClientRect().right > sheet.right + 0.5)
                    .map((el) => el.id || el.className);
            })()""")
            check(f"seal controls inside sheet {scheme} {width}px", not sp_clipped, str(sp_clipped))
            vp.screenshot(path=str(WORK / f"shot-open-{scheme}-{width}.png"), full_page=True)
            unseal(vp, PASSWORD)
            vp.screenshot(path=str(WORK / f"shot-unsealed-{scheme}-{width}.png"), full_page=True)
            ctx.close()

    browser.close()

failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
