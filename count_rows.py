import os

OUT_DIR = r"C:\Users\User\Desktop\fyp\decoded_blobs"

for fname in sorted(os.listdir(OUT_DIR)):
    path = os.path.join(OUT_DIR, fname)
    size = os.path.getsize(path)
    rows = "-"
    if fname.endswith((".csv", ".txt")):
        with open(path, "rb") as f:
            data = f.read()
        try:
            text = data.decode("utf-8")
            n_lines = text.count("\n")
            rows = n_lines - 1 if text.endswith("\n") else n_lines
        except UnicodeDecodeError:
            rows = "?"
    print(f"{fname:<20} size={size:<12} rows(approx data lines)={rows}")