import subprocess, os, re

REPO_DIR = r"C:\Users\User\Desktop\fyp"
BLOBS_DIR = os.path.join(REPO_DIR, "recovered_blobs")

def run(args):
    return subprocess.run(args, cwd=REPO_DIR, capture_output=True, text=True, errors="replace").stdout

hash_to_paths = {}

def index_commit(commit):
    tree_out = run(["git", "ls-tree", "-r", "--full-tree", commit])
    for line in tree_out.splitlines():
        m = re.match(r"\S+\s+blob\s+(\w+)\t(.+)", line)
        if m:
            h, path = m.group(1), m.group(2)
            hash_to_paths.setdefault(h, set()).add(f"{commit[:10]}: {path}")

fsck_out = run(["git", "fsck", "--full", "--no-reflog", "--unreachable", "--dangling"])
dangling_commits = re.findall(r"dangling commit (\w+)", fsck_out)
print(f"Dangling commits found: {len(dangling_commits)}")
for c in dangling_commits:
    index_commit(c)

all_commits = run(["git", "rev-list", "--all"]).split()
for c in all_commits:
    index_commit(c)

target_hashes = [f[:-4] for f in os.listdir(BLOBS_DIR) if f.endswith(".txt")]

print("\n=== Matches ===")
for h in target_hashes:
    paths = hash_to_paths.get(h)
    if paths:
        print(f"{h[:10]}  ->  {'; '.join(sorted(paths))}")
    else:
        print(f"{h[:10]}  ->  NOT FOUND (only staged once, never committed)")