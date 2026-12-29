"""Root timer job. Keeps the address allow list of sz-wf01-codex@ current and closes it when it cannot be kept current.

The only thing it changes is one runtime drop-in, /run/systemd/system/sz-wf01-codex@.service.d/50-egress.conf, plus a
daemon-reload. It never touches the firewall, routes, DNS settings, Docker, or any other unit. The drop-in lives in /run:
after a reboot the network is closed until the first successful refresh.

Closed means: no drop-in, so the unit's own IPAddressDeny=any applies. The network is closed when
  - /etc/sz-wf01/egress.off exists (emergency switch),
  - a name does not resolve to any address inside the pinned Cloudflare ranges, or the list is empty or too long,
    and the last good list is older than MAX_STALE seconds,
  - the daemon-reload fails.
"""
import ipaddress
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAMES = ("chatgpt.com", "auth.openai.com", "ab.chatgpt.com")
DNS_STUB = "127.0.0.53/32"
DROPIN = Path("/run/systemd/system/sz-wf01-codex@.service.d/50-egress.conf")
STATE = Path("/run/sz-wf01-egress/state.json")
DIRTY = Path("/run/sz-wf01-egress/reload-pending")
SWITCH = Path("/etc/sz-wf01/egress.off")
MAX_STALE = 3600
MAX_ADDRESSES = 64
ROUTED = [ipaddress.ip_network(n) for family in ("ipv4", "ipv6")
          for n in json.loads((HERE / "cloudflare.json").read_bytes())[family]]


def public(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        return False
    return ip.is_global and not ip.is_multicast and any(ip in net for net in ROUTED if net.version == ip.version)


def resolve(name):
    """Addresses of one name from the system resolver (the resolver's own configuration is not touched)."""
    out = subprocess.run(["getent", "ahosts", name], capture_output=True, text=True, timeout=20, check=False).stdout
    return {line.split()[0] for line in out.splitlines() if line.split()}


def reload():
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=60)


def apply():
    """daemon-reload, remembered until it has succeeded: a removed drop-in is not in force before the reload."""
    DIRTY.parent.mkdir(mode=0o700, exist_ok=True)
    DIRTY.write_text("1")
    reload()
    DIRTY.unlink()


def render(addresses):
    lines = ["[Service]", "IPAddressAllow=" + DNS_STUB] + ["IPAddressAllow=" + a for a in addresses]
    return "\n".join(lines) + "\n"


def close(log):
    if DROPIN.exists():
        DROPIN.unlink()
        try:
            DROPIN.parent.rmdir()
        except OSError:
            pass
        apply()
        log("сеть Codex закрыта")
    else:
        log("сеть Codex закрыта (допуска не было)")


def close_safely(log):
    try:
        close(log)
    except (OSError, subprocess.SubprocessError) as exc:
        log("закрыть через daemon-reload не удалось, повтор при следующем запуске: %s" % exc)
    return 1


def wanted(resolver, log):
    """Sorted addresses, or None when the list must not be trusted."""
    found = set()
    for name in NAMES:
        mine = set()
        for _ in range(3):
            mine |= resolver(name)
        good = {a for a in mine if public(a)}
        if len(mine) != len(good):
            log("%s: отброшено адресов вне разрешённых диапазонов: %d" % (name, len(mine) - len(good)))
        if not good:
            log("%s: нет ни одного допустимого адреса" % name)
            return None
        found |= good
    if len(found) > MAX_ADDRESSES:
        log("слишком много адресов: %d" % len(found))
        return None
    return sorted(found, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


def write(text):
    DROPIN.parent.mkdir(parents=True, exist_ok=True)
    tmp = DROPIN.with_name(".50-egress.new")
    tmp.write_text(text)
    tmp.chmod(0o644)
    os.replace(tmp, DROPIN)


def run(now=None, resolver=resolve, log=print):
    now = time.time() if now is None else now
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    try:
        if DIRTY.exists():
            apply()
        if SWITCH.exists():
            close(log)
            log("аварийный выключатель: " + str(SWITCH))
            return 0
    except (OSError, subprocess.SubprocessError) as exc:
        log("daemon-reload не удался, повтор при следующем запуске: %s" % exc)
        return 1
    addresses = wanted(resolver, log)
    if addresses is None:
        try:
            last = json.loads(STATE.read_bytes())["ok"]
        except (OSError, ValueError, KeyError):
            last = None
        if last is not None and now - last <= MAX_STALE and DROPIN.exists():
            log("обновить не удалось; прежний список действует ещё %d с" % (MAX_STALE - (now - last)))
            return 0
        return close_safely(log)
    text = render(addresses)
    if not DROPIN.exists() or DROPIN.read_text() != text:
        write(text)
        try:
            apply()
        except (OSError, subprocess.SubprocessError) as exc:
            log("daemon-reload не удался: %s" % exc)
            return close_safely(log) or 1
        log("список обновлён: %d адресов" % len(addresses))
    STATE.write_text(json.dumps({"ok": now, "addresses": addresses}))
    return 0


if __name__ == "__main__":
    sys.exit(run())
