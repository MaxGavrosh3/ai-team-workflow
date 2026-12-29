# WF-01 P0 handover for example / t_b9bf3cbb

Only deploy/p0/window is the root program. The earlier P0 transport/history and release instructions are superseded for this transaction. No controller, work, model, signature, network probe, real board CLI or real attachment is authorized here.

## Trust boundary

The coordinator must independently review the exact script SHA-256 and MANIFEST.json SHA-256 supplied with the handover. Use the two reviewed values from outside the staging tree. Never execute the user-owned script by pathname. From an existing root session use this loader from reviewed text with the two hex literals filled in. It executes only bytes already hashed in memory. The script reopens each staging component without symlinks, hashes before copying, and executes from verified root-owned storage.

```sh
/usr/bin/env -i PATH=/usr/bin:/bin HOME=/ LANG=C.UTF-8 /usr/bin/python3 -IB -c '
import hashlib,os,stat,sys
fd=os.open("/",os.O_PATH)
for part in (sys.argv[1]+"/deploy/p0/window").split("/")[1:]:
    assert part not in ("",".","..")
    fd=os.open(part,os.O_PATH|os.O_NOFOLLOW,dir_fd=fd)
s=os.fstat(fd)
assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<65536
raw=open("/proc/self/fd/"+str(fd),"rb").read(65536)
assert hashlib.sha256(raw).hexdigest()=="REVIEWED_WINDOW_SHA256"
exec(compile(raw,"reviewed-window","exec"),{"__name__":"__main__"})
' /home/operator/.hermes/example/lab/wf01-final-permanent-02/window-p0-02/work REVIEWED_MANIFEST_SHA256
```

## Acceptance and stop conditions

Keep an exclusive maintenance window. The controller and work units must remain idle. The root script records evidence in a new private /var/backups/sz-wf01/p0-* directory. It checks the installed base and the candidate, CLI and dependency pins, product mirror and installed template bytes before the first Q instance. The boot marker forbids a second diagnostic. Leave it in place.

D1 requires a synthetic home, a read-only nodev 1:3 mount, direct EACCES, initialize EOF with child exit 1 and the exact native error naming the entire config path. All other results block. A package reference is a separate blocker. The installed binary stays at 0.177.3. The full official package was checked in DEV only. The replacement uses a dedicated root-only managed 0444 zero-byte file on nodev /run, recreated by tmpfiles on boot. The client sees both the source and same-inode config read-only. The second probe must reach initialized and stop immediately. Both probes intentionally fail their units and suppress success actions. No account or model RPC is sent by the observer.

The controller keeps ProtectHome=yes. Only the existing directory is bound. Transport code lives under /opt/sz-wf01/transport. The command checks the mount and board identity. The kernel ACL changes are limited to named ctl access on the board directory, DB, present WAL/SHM and existing card attachment directory. The two directories have default entries for ctl and the board owner to handle recreation. No home traversal, shared group or recursive permission change is needed. A replacement board or device identity change requires fresh review. Other services get no new ACL. The disposable fixture must pass two generations of a real owner writer and a read-only ctl mount, a writable fixture attachment and owner readback. The live check uses stat, access and shared init-lock checks only. It never opens a live SQLite connection.

The pinned stock parser, show and attach handlers use a bounded connection adapter. List uses the stock list query and JSON serializer to avoid its CLI scheduler. Reads use a transaction with mode=ro and query_only. No auto-init, repair, migration or alternate database is allowed. A read-only filesystem with unusable WAL state fails closed. The controller bind permits normal SQLite sidecar recreation. The only write command accepts the controller's existing status_update attachment shape. The stock writer records the owner's absolute blob path. The current controller policy and cursor gates remain mandatory.

On a handled failure the transaction unwinds ACLs on the pinned descriptors, files, release link and unit definitions and reloads the manager. Do not retry on inconclusive evidence. Keep the backup and investigate manager errors or a concurrent inode change before any further action. No script can guarantee rollback across power loss or SIGKILL. Never restore a database or sidecar from backup.

## Owner evidence

Require the final HANDOVER ONLY record, both invocation IDs and config results, the ctl fixture results, live metadata check, inactive controller, candidate manifest and payload hashes, product profile da7b57e3710f02785ccbffdd35fb15618345225d38ece5dffb2eee8b8bb0fb0d, upstream 10320acc276c4b4848226da74e80d4f1d17e1da4, local mirror /var/lib/sz-wf01/mirror at 3ee8fa7c07ef2a65cabe25709d0686ee94f2abbd and writable frontend/nginx.conf. The owner must separately review policy, issue 413 epoch and last-comment evidence, policy digest, profile and manifest bindings, expiry and signed cursor. This window does not fetch history, invent cursor values, sign, change verified flags or activate. The historical synthetic policy example is inapplicable.

DEV evidence is in proof/p0-combined.txt. Build inputs are listed in stock.files, deps.files and kit.json. The compressed payload is in the manifest. No operator download or rebuild is required.
