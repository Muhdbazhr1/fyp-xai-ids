import subprocess, os

REPO_DIR = r"C:\Users\User\Desktop\fyp"
BLOBS_DIR = os.path.join(REPO_DIR, "recovered_blobs")
OUT_DIR = os.path.join(REPO_DIR, "decoded_blobs")
os.makedirs(OUT_DIR, exist_ok=True)

def detect_type(data: bytes) -> str:
    if data[:2] in (b"\x80\x04", b"\x80\x03", b"\x80\x02"):
        return "pkl"
    if data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1"):
        return "pcap"
    try:
        text = data.decode("utf-8")
        first_line = text.splitlines()[0] if text.splitlines() else ""
        return "csv" if "," in first_line else "txt"
    except UnicodeDecodeError:
        return "bin"

summary = []
for fname in sorted(os.listdir(BLOBS_DIR)):
    if not fname.endswith(".txt"):
        continue
    blob_hash = fname[:-4]
    try:
        result = subprocess.run(["git", "cat-file", "-p", blob_hash],
                                 cwd=REPO_DIR, capture_output=True, check=True)
    except subprocess.CalledProcessError as e:
        summary.append((blob_hash, "ERROR", 0, str(e.stderr[:100])))
        continue
    data = result.stdout
    ftype = detect_type(data)
    out_path = os.path.join(OUT_DIR, f"{blob_hash[:10]}.{ftype}")
    with open(out_path, "wb") as f:
        f.write(data)
    preview = data[:120].decode("utf-8", errors="replace").replace("\n", " ") if ftype in ("csv", "txt") else ""
    summary.append((blob_hash[:10], ftype, len(data), preview))

print(f"{'hash':<12}{'type':<6}{'size':<10}preview")
for h, t, s, p in summary:
    print(f"{h:<12}{t:<6}{s:<10}{p}")