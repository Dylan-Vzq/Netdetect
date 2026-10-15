# Three-person GitLab workflow

1. Create a GitLab group and private project `netdetect`; invite all three members.
2. Protect `main`: nobody pushes directly; merges through reviewed Merge Requests.
3. Each member clones the repository via HTTPS and configures their own Git identity and Personal Access Token. Never share tokens.
4. Start from an Issue. Run `git switch main && git pull --ff-only origin main`.
5. Create a branch: `git switch -c feat/gui-dashboard` (or `feat/csv-import`, `feat/detection-rules`).
6. Make a focused change, run `python -m pytest`, then `git add <files>` and `git commit -m "feat: add dashboard layout"`.
7. `git push -u origin <branch>` and open a Merge Request targeting `main`.
8. A different member reviews; resolve discussions; merge when CI passes.
9. Everyone updates local `main` with `git switch main && git pull --ff-only origin main`.

Each member must push their own genuine commit. Do not fabricate contribution history.
Suggested initial issues: GUI skeleton; CSV schema and import; detection rule interfaces.
