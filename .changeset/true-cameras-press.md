---
adwardo: minor
---

Use a smaller, shell-free Docker image built from `scratch`. The image now runs `adwardo --healthcheck` itself. Update `compose.yaml` to drop the old `wget` check. For first-run credentials, use `docker compose exec adwardo adwardo --show-initial-password` and, after signing in, `docker compose exec adwardo adwardo --remove-initial-password`.
