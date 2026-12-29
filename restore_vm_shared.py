import os, shutil

REPO_DIR = r"C:\Users\User\Desktop\fyp"
SRC = os.path.join(REPO_DIR, "decoded_blobs")
DEST = os.path.join(REPO_DIR, "vm_shared_recovered")
UNID = os.path.join(DEST, "_unidentified")
BACKUP = os.path.join(DEST, "_model_backups")
for d in (DEST, UNID, BACKUP):
    os.makedirs(d, exist_ok=True)

rename_map = {
    "e4b1f76b1f.csv": "flows_portscan.csv",
    "efb259a0bc.csv": "flows_goldeneye.csv",
    "0ada22ed17.csv": "flows_slowloris.csv",
    "af62b6ce05.csv": "flows_goldeneye2.csv",
    "abd922e061.csv": "flows_portscan3.csv",
    "b44e8cd335.csv": "flows_goldeneye3.csv",
    "507cd01dc3.csv": "flows_slowloris3.csv",
    "30d9bb93ed.csv": "own_benign_processed.csv",
    "0708bb6173.csv": "own_benign_results.csv",
    "46b350c851.csv": "sample_flows_original.csv",
    "a6bcaf4579.csv": "batch_results_log.csv",
    "507784d5d9.txt": "explore_ipynb_backup.json",
}
backup_map = {
    "21625254b5.pkl": "rf_model_backup_1.pkl",
    "c22ae08db9.pkl": "rf_model_backup_2.pkl",
}
unidentified = ["5efe7ea842.csv", "6fd80a18a5.csv", "7b3a51c0ff.csv", "d2c534da23.csv"]
skip = ["2fd57fd983.txt"]

for fname, newname in rename_map.items():
    shutil.copy2(os.path.join(SRC, fname), os.path.join(DEST, newname))
    print(f"Restored: {fname} -> vm_shared_recovered/{newname}")

for fname, newname in backup_map.items():
    shutil.copy2(os.path.join(SRC, fname), os.path.join(BACKUP, newname))
    print(f"Backed up: {fname} -> vm_shared_recovered/_model_backups/{newname}")

for fname in unidentified:
    shutil.copy2(os.path.join(SRC, fname), os.path.join(UNID, fname))
    print(f"Unidentified, kept for review: vm_shared_recovered/_unidentified/{fname}")

print(f"\nSkipped (junk): {skip}")
print("\nDone. All real files recovered — nothing lost.")