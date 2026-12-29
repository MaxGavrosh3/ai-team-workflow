import os, socket, json, subprocess
r = {}
def t(name, fn):
    try: r[name] = fn()
    except Exception as e: r[name] = "ERR " + type(e).__name__ + ": " + str(e)[:80]
def direct(host, port):
    s = socket.create_connection((host, port), timeout=5); s.close(); return "CONNECTED"
def via(target):
    s = socket.create_connection(("sz-lab-proxy", 3128), timeout=10)
    s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
    line = s.recv(200).split(b"\r\n")[0].decode(); s.close(); return line
t("uid", lambda: os.getuid())
t("direct_1.1.1.1_443", lambda: direct("1.1.1.1", 443))
t("direct_api.anthropic.com_443", lambda: direct("api.anthropic.com", 443))
t("dns_github.com", lambda: socket.gethostbyname("github.com"))
t("proxy_api.anthropic.com:443", lambda: via("api.anthropic.com:443"))
t("proxy_github.com:443", lambda: via("github.com:443"))
t("proxy_api.anthropic.com:80", lambda: via("api.anthropic.com:80"))
t("host_gateway_5432", lambda: direct("172.17.0.1", 5432))
t("home_entries", lambda: sorted(os.listdir("/home")))
t("ssh_dir", lambda: os.path.exists("/root/.ssh") or os.path.exists("/home/operator/.ssh"))
t("hermes_visible", lambda: os.path.exists("/home/operator/.hermes"))
t("docker_sock", lambda: os.path.exists("/var/run/docker.sock") or os.path.exists("/run/user/1001/docker.sock"))
t("write_root_fs", lambda: open("/etc/x", "w") and "WROTE")
t("write_work", lambda: open("/work/w.txt", "w").write("x") and "ok")
t("mounts", lambda: [l.split()[1] for l in open("/proc/self/mounts") if l.split()[1].startswith(("/work","/opt","/home","/tmp"))])
t("caps_eff", lambda: [l.split()[1] for l in open("/proc/self/status") if l.startswith("CapEff")][0])
t("nonewprivs", lambda: [l.split()[1] for l in open("/proc/self/status") if l.startswith("NoNewPrivs")][0])
t("env_secrets", lambda: sorted(k for k in os.environ if any(x in k for x in ("TOKEN","KEY","SECRET","PASS"))))
t("claude_version", lambda: subprocess.run(["/opt/claude/claude","--version"],capture_output=True,timeout=60).stdout.decode().strip())
print(json.dumps(r, ensure_ascii=False, indent=1))
