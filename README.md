# vscodl

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Code Style](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

> High-performance, concurrent media downloader for public VSCO profiles with automated Cloudflare bypass.

`vscodl` is an autonomous, lightweight command-line interface (CLI) tool designed to crawl and download high-resolution media from public VSCO profiles. It integrates advanced network impersonation techniques to bypass perimeter bot protections reliably without requiring browser engines (like Selenium or Playwright) or manual API key configuration.

---

## Features

- **TLS/HTTP-2 Impersonation**: Uses `curl_cffi` to mimic Google Chrome's TLS handshake (JA3/JA4) and headers, preventing `403 Forbidden` errors on VSCO pagination API endpoints.
- **Concurrency & Speed**: Thread-safe downloads utilizing `ThreadPoolExecutor` with highly efficient buffered I/O streaming.
- **Zero-Waste Idempotency**: Inspects existing target folders and skips already-downloaded media automatically based on VSCO media IDs.
- **Smart Session Sync**: Automatically binds active session and `cf_clearance` cookies from local Chrome or Firefox profiles using `browser_cookie3`.
- **Interactive Console UI**: Displays high-fidelity progress tracking using `tqdm` featuring real-time download speeds, items completed, and execution stats.
- **Graceful Interruption**: Comprehensive signal handling (`Ctrl+C`) ensures concurrent threads abort cleanly without corrupted partial files or traceback leaks.

---

## Installation

Ensure you have Python 3.8 or higher installed on your system.

1. Clone this repository:
   ```bash
   git clone https://github.com/xxchorizox/vscodl.git
   cd vscodl
   ```

2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

Run the script by providing the target public VSCO profile username as a positional argument.

```bash
python3 vscodl.py <username> [options]
```

### Options

| Option | Shortcut | Description | Default |
| :--- | :--- | :--- | :--- |
| `username` | *None* | Target VSCO public profile username | *Required* |
| `--limit` | `-l` | Number of media items requested per API page | `20` |
| `--workers` | `-w` | Maximum concurrent download threads | `4` |
| `--token` | `-t` | Manually specify a custom `Authorization: Bearer` token | `None` |
| `--debug` | `-d` | Print verbose debugging logs | `False` |

---

## Under the Hood

### Cloudflare Evasion

VSCO employs Cloudflare Bot Management to protect its internal GraphQL and pagination endpoints. Standard Python HTTP libraries (such as `requests` or `urllib`) are instantly flagged and blocked during subsequent pagination calls. 

`vscodl` avoids detection by:
1. Impersonating a specific browser profile (`chrome146`) at the TLS level using `curl_cffi`. This mimics Chrome's exact ciphers, extensions, and JA3 fingerprint.
2. Synchronizing active `cf_clearance` bypass cookies directly from Chrome or Firefox to maintain session integrity.
3. Introducing randomized jitter delays (0.5s - 1.5s) between sequential crawler page hits to mimic standard human navigation.

> [!IMPORTANT]
> If `browser_cookie3` fails or is not installed, the downloader will automatically fall back to guest session handshakes. For large profiles, it is highly recommended to have the target user's page loaded or active in your browser prior to launching the script.

### Graceful Signal Handling

When a termination signal (`SIGINT` / `Ctrl+C`) is caught:
- The crawler halts immediate page parsing.
- The thread pool sets a termination event.
- Ongoing worker downloads finish their active block buffer, close their file descriptors, and cleanly remove any partially-written files to avoid filesystem pollution.
