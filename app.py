#!/usr/bin/env python3
"""
Adriel's Ethical Hacking Toolkit  -  Gradio Interface
IST 4620 - Pen Testing & Ethical Hacking
Author: Adriel Uribe De La Cruz

A personal, multi-function reconnaissance tool with a web UI.
Built in Python with the help of local AI (CoyoteGPT / Qwen Coder).

FOR AUTHORIZED / LAB USE ONLY. Only scan systems you own or have
explicit written permission to test.

Run:
    pip install gradio
    python app.py
The console prints a local URL and (share=True) a public share link.
"""

import socket
import ssl
import hashlib
import threading
import subprocess
from queue import Queue
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError

import gradio as gr

# ----------------------------------------------------------------------
# 1. PORT SCANNER
# ----------------------------------------------------------------------
def port_scanner(target, port_range, threads):
    """Multithreaded TCP connect scan with service names."""
    if not target.strip():
        return "Please enter a target host or IP."
    try:
        target_ip = socket.gethostbyname(target.strip())
    except socket.gaierror:
        return f"Could not resolve host: {target}"

    # Parse the port range ("1-1024" or "22,80,443")
    ports = []
    try:
        for part in port_range.replace(" ", "").split(","):
            if "-" in part:
                a, b = part.split("-")
                ports.extend(range(int(a), int(b) + 1))
            elif part:
                ports.append(int(part))
    except ValueError:
        return "Invalid port range. Use e.g. 1-1024 or 22,80,443"

    open_ports = []
    lock = threading.Lock()
    q = Queue()
    for p in ports:
        q.put(p)

    def worker():
        while not q.empty():
            port = q.get()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.8)
            try:
                if s.connect_ex((target_ip, port)) == 0:
                    try:
                        svc = socket.getservbyport(port)
                    except OSError:
                        svc = "unknown"
                    with lock:
                        open_ports.append((port, svc))
            except socket.error:
                pass
            finally:
                s.close()
                q.task_done()

    start = datetime.now()
    workers = [threading.Thread(target=worker, daemon=True)
               for _ in range(min(int(threads), len(ports) or 1))]
    for w in workers:
        w.start()
    q.join()
    elapsed = (datetime.now() - start).total_seconds()

    if not open_ports:
        return f"Scan complete in {elapsed:.1f}s — no open ports found on {target} ({target_ip})."
    out = [f"Scan of {target} ({target_ip}) — {len(open_ports)} open port(s) in {elapsed:.1f}s\n"]
    out.append(f"{'PORT':>6}  {'STATE':<6}  SERVICE")
    out.append("-" * 30)
    for port, svc in sorted(open_ports):
        out.append(f"{port:>6}  {'open':<6}  {svc}")
    return "\n".join(out)


# ----------------------------------------------------------------------
# 2. BANNER GRABBER
# ----------------------------------------------------------------------
def banner_grabber(target, port):
    """Connect to one port and read the service banner."""
    if not target.strip():
        return "Please enter a target."
    try:
        target_ip = socket.gethostbyname(target.strip())
    except socket.gaierror:
        return f"Could not resolve host: {target}"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((target_ip, int(port)))
        # Nudge HTTP ports to respond
        if int(port) in (80, 8080, 8180, 8000):
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(2048).decode(errors="ignore").strip()
        s.close()
        return banner if banner else "(connected, but no banner returned)"
    except Exception as e:
        return f"Could not grab banner from {target}:{port} — {e}"


# ----------------------------------------------------------------------
# 3. DNS / HOST LOOKUP
# ----------------------------------------------------------------------
def dns_lookup(host):
    """Forward + reverse DNS resolution."""
    if not host.strip():
        return "Please enter a hostname or IP."
    host = host.strip()
    out = []
    try:
        name, aliases, ips = socket.gethostbyname_ex(host)
        out.append(f"Hostname : {name}")
        if aliases:
            out.append(f"Aliases  : {', '.join(aliases)}")
        out.append(f"IP(s)    : {', '.join(ips)}")
        # Reverse lookup on the first IP
        try:
            rev = socket.gethostbyaddr(ips[0])[0]
            out.append(f"Reverse  : {rev}")
        except socket.herror:
            out.append("Reverse  : (no PTR record)")
    except socket.gaierror as e:
        return f"Lookup failed for {host} — {e}"
    return "\n".join(out)


# ----------------------------------------------------------------------
# 4. HTTP HEADER INSPECTOR
# ----------------------------------------------------------------------
def http_headers(url):
    """Fetch HTTP response headers and flag missing security headers."""
    if not url.strip():
        return "Please enter a URL."
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        req = Request(url, method="HEAD", headers={"User-Agent": "EthicalToolkit/1.0"})
        resp = urlopen(req, timeout=5)
        headers = dict(resp.headers)
    except URLError as e:
        return f"Request failed — {e}"
    except Exception as e:
        return f"Error — {e}"

    out = [f"Status: {resp.status} {resp.reason}\n", "Response headers:"]
    for k, v in headers.items():
        out.append(f"  {k}: {v}")

    # Simple security-header audit
    wanted = ["Strict-Transport-Security", "Content-Security-Policy",
              "X-Frame-Options", "X-Content-Type-Options"]
    missing = [h for h in wanted if h not in headers]
    out.append("\nSecurity-header check:")
    if missing:
        out.append("  MISSING: " + ", ".join(missing))
    else:
        out.append("  All common security headers present.")
    return "\n".join(out)


# ----------------------------------------------------------------------
# 5. HASH GENERATOR / IDENTIFIER
# ----------------------------------------------------------------------
def hash_text(text, algo):
    if not text:
        return "Enter text to hash."
    h = hashlib.new(algo)
    h.update(text.encode())
    return f"{algo.upper()}:\n{h.hexdigest()}"


def identify_hash(h):
    """Guess a hash type by length."""
    h = h.strip()
    lengths = {32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224",
               64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}
    if not h:
        return "Paste a hash to identify."
    guess = lengths.get(len(h), "Unknown length — not a standard hex hash")
    return f"Length: {len(h)} chars\nLikely type: {guess}"


# ----------------------------------------------------------------------
# GRADIO UI
# ----------------------------------------------------------------------
with gr.Blocks(title="Adriel's Ethical Hacking Toolkit") as demo:
    gr.Markdown(
        "# 🛡️ Adriel's Ethical Hacking Toolkit\n"
        "A personal reconnaissance tool — IST 4620 Pen Testing & Ethical Hacking.\n\n"
        "**For authorized / lab use only. Scan only systems you own or have written permission to test.**"
    )

    with gr.Tab("Port Scanner"):
        with gr.Row():
            ps_target = gr.Textbox(label="Target (IP or hostname)", placeholder="192.168.1.194")
            ps_ports = gr.Textbox(label="Ports", value="1-1024", placeholder="1-1024 or 22,80,443")
            ps_threads = gr.Slider(10, 300, value=100, step=10, label="Threads")
        ps_btn = gr.Button("Scan", variant="primary")
        ps_out = gr.Textbox(label="Results", lines=18)
        ps_btn.click(port_scanner, [ps_target, ps_ports, ps_threads], ps_out)

    with gr.Tab("Banner Grabber"):
        with gr.Row():
            bg_target = gr.Textbox(label="Target", placeholder="192.168.1.194")
            bg_port = gr.Number(label="Port", value=21)
        bg_btn = gr.Button("Grab Banner", variant="primary")
        bg_out = gr.Textbox(label="Banner", lines=8)
        bg_btn.click(banner_grabber, [bg_target, bg_port], bg_out)

    with gr.Tab("DNS Lookup"):
        dns_in = gr.Textbox(label="Hostname or IP", placeholder="example.com")
        dns_btn = gr.Button("Look Up", variant="primary")
        dns_out = gr.Textbox(label="Results", lines=8)
        dns_btn.click(dns_lookup, dns_in, dns_out)

    with gr.Tab("HTTP Headers"):
        hh_in = gr.Textbox(label="URL", placeholder="http://192.168.1.194")
        hh_btn = gr.Button("Fetch Headers", variant="primary")
        hh_out = gr.Textbox(label="Results", lines=18)
        hh_btn.click(http_headers, hh_in, hh_out)

    with gr.Tab("Hash Tools"):
        with gr.Row():
            ht_text = gr.Textbox(label="Text to hash")
            ht_algo = gr.Dropdown(["md5", "sha1", "sha256", "sha512"],
                                  value="sha256", label="Algorithm")
        ht_btn = gr.Button("Generate Hash", variant="primary")
        ht_out = gr.Textbox(label="Hash", lines=3)
        ht_btn.click(hash_text, [ht_text, ht_algo], ht_out)

        gr.Markdown("---")
        id_in = gr.Textbox(label="Identify a hash (paste hex)")
        id_btn = gr.Button("Identify")
        id_out = gr.Textbox(label="Guess", lines=3)
        id_btn.click(identify_hash, id_in, id_out)

    gr.Markdown("---\n*Built in Python with local AI assistance (CoyoteGPT / Qwen Coder). "
                "Author: Adriel Uribe De La Cruz.*")

if __name__ == "__main__":
    # share=True gives a public *.gradio.live link to submit for the assignment.
    demo.launch(share=True)
