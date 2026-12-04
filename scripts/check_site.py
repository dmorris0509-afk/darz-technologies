from pathlib import Path
root=Path(__file__).resolve().parents[1]/"site"
for name in ["index.html","styles.css","app.js"]:
    path=root/name
    if not path.is_file() or path.stat().st_size==0:
        raise SystemExit("FAIL: missing or empty "+str(path))
html=(root/"index.html").read_text(encoding="utf-8").upper()
for marker in ["DAR-Z TECHNOLOGIES","RECONSTRUCT BEFORE CONCLUDING","PAID PILOT"]:
    if marker not in html: raise SystemExit("FAIL: missing site marker "+marker)
print("PASS: public site assets and required messaging verified")
