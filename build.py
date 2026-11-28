import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def csp_hash(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def build(src: Path, out: Path) -> None:
    if not src.is_file():
        raise SystemExit(f"Source file not found: {src}\nPut lacre.src.html next to build.py or pass its path.")
    if src.resolve() == out.resolve():
        raise SystemExit("Source and output must be different files.")
    html = src.read_text(encoding="utf-8").replace("\r\n", "\n")
    styles = re.findall(r"<style>(.*?)</style>", html, flags=re.S)
    scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    if len(styles) != 1 or len(scripts) != 1:
        raise SystemExit("Expected exactly one inline <style> and one executable <script> in the source.")
    if "__STYLE_HASH__" not in html or "__SCRIPT_HASH__" not in html:
        raise SystemExit("CSP placeholders not found. Pass lacre.src.html as the source, not an already built lacre.html.")
    html = html.replace("__STYLE_HASH__", csp_hash(styles[0]), 1)
    html = html.replace("__SCRIPT_HASH__", csp_hash(scripts[0]), 1)
    out.write_text(html, encoding="utf-8", newline="\n")
    print(f"Built {out}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build lacre.html from lacre.src.html with CSP hashes.")
    parser.add_argument("source", nargs="?", type=Path, default=HERE / "lacre.src.html")
    parser.add_argument("output", nargs="?", type=Path, default=HERE / "lacre.html")
    args = parser.parse_args()
    build(args.source, args.output)


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        sys.exit(f"File error: {error.strerror or error}")
