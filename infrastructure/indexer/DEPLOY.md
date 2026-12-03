# Production deployment

These commands require administrator access to the XGTX public web host.

## One-command deployment from the XGTX Windows laptop

Download or clone this repository, open PowerShell in `infrastructure/indexer`, and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy-from-windows.ps1
```

The script uses the existing passphrase-protected key at
`$env:USERPROFILE\.ssh\xgtx-deploy`, uploads only the indexer deployment files to
`root@5.78.219.248`, creates timestamped backups, validates the source feed,
starts the unprivileged service, checks Nginx before reloading it, and verifies
the public TLS health endpoint. It refuses to modify Nginx unless it finds
exactly one enabled `xgtxchain.com` configuration.

## Manual deployment

1. Create an unprivileged service account and data directory.

   ```bash
   sudo useradd --system --home /var/lib/xgtx-indexer --shell /usr/sbin/nologin xgtx-indexer
   sudo install -d -o xgtx-indexer -g xgtx-indexer -m 0750 /var/lib/xgtx-indexer /opt/xgtx/indexer
   ```

2. Copy `xgtx_indexer.py` and `xgtx_quote.py` to `/opt/xgtx/indexer/`, owned by root. Use mode `0755` for the indexer entry point and `0644` for the quote module. Copy `xgtx-indexer.service` to `/etc/systemd/system/`.

3. Verify the live source once before enabling the service.

   ```bash
   sudo -u xgtx-indexer /usr/bin/python3 /opt/xgtx/indexer/xgtx_indexer.py \
     --once --database /var/lib/xgtx-indexer/index.sqlite3
   ```

4. Enable and verify.

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now xgtx-indexer
   curl --fail http://127.0.0.1:48400/health
   ```

5. Add `nginx-location.conf` inside the existing TLS virtual host. Ensure the referenced `limit_req_zone` exists in the HTTP configuration, validate with `sudo nginx -t`, then reload Nginx.

6. Monitor service failures and database growth. Back up `/var/lib/xgtx-indexer/index.sqlite3` with SQLite's online backup mechanism or while the service is stopped.

Do not expose daemon RPC or wallet-RPC through this proxy. Only the indexer's read-only HTTP port belongs behind the public reverse proxy.


## Read-only swap quotes

The public API can calculate a deterministic direct-pool quote from the latest
indexed reserve snapshot:

```bash
curl --get --fail 'https://xgtxchain.com/indexer/v1/quote' \
  --data-urlencode 'input_asset=<64-character asset id>' \
  --data-urlencode 'output_asset=<64-character asset id>' \
  --data-urlencode 'amount_in=<atomic integer amount>' \
  --data-urlencode 'slippage_bps=50'
```

The response reports the separately rounded LP and protocol fees, effective
input, expected output, minimum output, price impact, selected pool, snapshot
height, synchronization readiness, and reserve inputs. All amounts are atomic
integer strings. The endpoint evaluates direct pools only and selects the
largest output.

This endpoint is strictly read-only. It does not construct, sign, broadcast, or
guarantee a transaction. Clients must refuse execution when `ready` is false
and must obtain a fresh quote before showing a final confirmation.



## Backup verification and restore drill

The maintenance timer creates a private, integrity-checked SQLite backup in
`/var/backups/xgtx-indexer/data`. Backups are created with SQLite's online
backup API, written to a temporary file, verified read-only, and atomically
renamed into place.

Verify the timer and newest backup without changing production:

```bash
sudo systemctl status xgtx-indexer-maintenance.timer --no-pager
sudo systemctl start xgtx-indexer-maintenance.service
sudo journalctl -u xgtx-indexer-maintenance.service -n 20 --no-pager
sudo -u xgtx-indexer /usr/bin/python3 - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, "/opt/xgtx/indexer")
from xgtx_indexer_maintenance import verify_database
backup = max(Path("/var/backups/xgtx-indexer/data").glob("index-*.sqlite3"))
verify_database(backup)
print(backup)
PY
```

Perform restoration first as an isolated drill. Never overwrite the live
database while the indexer is running.

```bash
drill=$(mktemp -d)
sudo cp "$(sudo find /var/backups/xgtx-indexer/data -maxdepth 1 -name 'index-*.sqlite3' -printf '%T@ %p\n' | sort -nr | head -1 | cut -d' ' -f2-)" "$drill/index.sqlite3"
sudo chown "$(id -u):$(id -g)" "$drill/index.sqlite3"
python3 - <<PY
from pathlib import Path
import sqlite3
database = Path("$drill/index.sqlite3")
with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
    result = connection.execute("PRAGMA integrity_check").fetchone()
    height = connection.execute("SELECT MAX(height) FROM snapshots").fetchone()
assert result == ("ok",), result
print({"integrity": result[0], "latest_height": height[0]})
PY
rm -rf -- "$drill"
```

A real restore requires a maintenance window, a second copy of the current
database, the indexer service stopped, ownership reset to
`xgtx-indexer:xgtx-indexer`, and a successful local health check before Nginx
traffic is resumed. Record the backup filename, checksum, restored height, and
operator in the incident log.
