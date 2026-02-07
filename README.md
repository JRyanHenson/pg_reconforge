# PG Exercise Artifacts Helper

Interactive Python script to:
- collect target IP, PG exercise name, and artifact directory,
- run recommended TCP/UDP `nmap` scans,
- store scan output under `NMAP/`, and
- generate a notes template `.md` file with service-specific enumeration sections.

## Run

```bash
cd /home/kali/scripts/pg_reconforge
python3 pg_reconforge.py
```

## Non-Interactive CLI Mode

Use `--yes` plus required values:

```bash
python3 pg_reconforge.py \
  --yes \
  --target 192.168.45.123 \
  --name "PG Exercise 3" \
  --artifacts-dir /home/kali/ProvingGround/artifacts/exercise3
```

Scan behavior flags (pick one):
- `--run-default-scans` (TCP quick/full + UDP quick)
- `--run-all-scans` (includes full UDP)
- `--skip-all-scans` (only parse existing XML and generate notes)

## Output

- NMAP files: `<artifacts_dir>/NMAP/*.nmap|*.gnmap|*.xml`
- Notes: `<artifacts_dir>/<Exercise_Name>.md`
