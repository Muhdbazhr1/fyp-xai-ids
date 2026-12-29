import os

OUT_DIR = r"C:\Users\User\Desktop\fyp\decoded_blobs"

for fname in sorted(os.listdir(OUT_DIR)):
    path = os.path.join(OUT_DIR, fname)
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read()
    rows, header = "-", ""
    if fname.endswith((".csv", ".txt")):
        try:
            text = data.decode("utf-8")
            lines = text.splitlines()
            rows = len(lines) - 1 if lines else 0
            header = lines[0][:90] if lines else ""
        except UnicodeDecodeError:
            rows = "?"
    print(f"{fname:<18} size={size:<10} rows={str(rows):<8} header={header}")