# tor-measure

Verify Tor exit nodes using three independent verifiers:

1. **Onionoo** — relay metadata from the Tor Metrics API
2. **TCP scan** — probe advertised OR ports for reachability
3. **Circuit build** — attempt a real Tor circuit through the relay (requires Tor daemon)

## Requirements

- Python 3.10+
- Tor daemon

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Install Tor:

```bash
# Debian/Ubuntu
apt install tor

# RHEL/Rocky
yum install tor

# macOS
brew install tor
```

## Usage

Start the Tor daemon before running the script:

```bash
tor --ControlPort 9051 --CookieAuthentication 0 --HashedControlPassword ""
```

Wait for `Bootstrapped 100%`, then run:

```bash
python3 verify_exit_nodes.py [--input exit_ip.txt] [--output results.csv] \
                             [--workers 50] [--timeout 5] [--batch 100] \
                             [--tor-host 127.0.0.1] [--tor-port 9051] \
                             [--tor-password ""] [--circuit-timeout 10] \
                             [--skip-circuit] [--only-circuit]
```

| Flag | Default | Description |
|---|---|---|
| `--input` | `exit_ip.txt` | Input file (ExitNode format or plain IP list) |
| `--output` | `results.csv` | CSV output path |
| `--workers` | `50` | Parallel worker threads |
| `--timeout` | `5` | TCP / Onionoo timeout (seconds) |
| `--batch` | `100` | Onionoo fingerprints per request |
| `--tor-host` | `127.0.0.1` | Tor control host |
| `--tor-port` | `9051` | Tor control port |
| `--tor-password` | `` | Tor control password |
| `--circuit-timeout` | `10` | Per-circuit build timeout (seconds) |
| `--skip-circuit` | off | Skip verifier 3 (circuit build) |
| `--only-circuit` | off | Run verifier 3 only (skip Onionoo + TCP) |
