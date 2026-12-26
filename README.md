# Port scanner

A multi-threaded TCP port scanner in Python, packaged as `securescanner`. It finds open ports on a host, reads the banner each service sends back, flags ports that are often exposed by mistake, and writes the results to JSON and CSV.

I wrote it to learn how scanners work. Only scan machines you own or have permission to test.

## What it does

- Scans a port range with a thread pool (50 threads by default)
- Grabs service banners, including over TLS
- Guesses the operating system from the web server's reply on port 80. It looks for words like "Windows" or "Apache" in the reply, so it is a rough guess, not real fingerprinting
- Matches open ports against a short built-in list of known risks, such as Telnet on 23, anonymous FTP on 21 or BlueKeep (CVE-2019-0708) on 3389. It lists what to check, it doesn't test for it
- A `--stealth` option that waits between connections, so the scan is slower and less noisy
- Reports as JSON and CSV, plus a log file

## Installation

You can install SecureScanner directly from PyPI:

```bash
pip install securescanner
```

Or install from source:

```bash
git clone https://github.com/BreyeFoka/securescanner.git
cd securescanner
pip install .
```

## Usage

### Command line interface

The tool provides an intuitive command-line interface for security testing operations.

Basic usage:

```bash
securescanner 192.168.1.1
```

Advanced options:

```bash
securescanner 192.168.1.1 -s 1 -e 1024 -t 50 --stealth -o ./reports
```

Available options:

- `-s, --start`: Start port number (default: 1)
- `-e, --end`: End port number (default: 1024)
- `-t, --threads`: Number of concurrent threads (default: 50)
- `--stealth`: Enable stealth mode for careful scanning
- `-o, --output-dir`: Custom directory for reports and logs
- `-v, --version`: Display version information
- `-d, --debug`: Enable detailed debug logging

### Python API

```python
from securescanner import SecurityScanner

# Create a scanner instance
scanner = SecurityScanner('192.168.1.1', output_dir='./reports')

# Optional: Enable stealth mode
scanner.rate_limit = 0.5  # 500ms between connection attempts

# Run the scan
scanner.scan(start_port=1, end_port=1024, num_threads=50)
```

## Output files

The scanner generates three types of output files:

1. `security_scan.log`: Detailed scan logs (in the output directory)
2. `security_report.json`: Comprehensive JSON report
3. `security_report.csv`: Spreadsheet-friendly report

### Sample JSON report

```json
{
    "scan_info": {
        "target": "192.168.1.1",
        "timestamp": "2025-08-12 10:00:00",
        "os_detection": "Linux (Apache)"
    },
    "open_ports": [
        {
            "port": 80,
            "service": "http",
            "banner": "Apache/2.4.41 (Ubuntu)",
            "vulnerabilities": [
                "Directory Traversal",
                "SQL Injection",
                "XSS"
            ]
        }
    ]
}
```

## Security considerations

This tool should only be used for authorized security testing. Unauthorized port scanning may be illegal in some jurisdictions. Always ensure you have permission to scan the target system.

Features like stealth mode and rate limiting are provided to help avoid triggering security systems, but they should be used responsibly.

## Development

### Setting up development environment

```bash
git clone https://github.com/BreyeFoka/securescanner.git
cd securescanner
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -e .
```

### Running tests

```bash
python -m pytest tests/
```

## License

MIT. See `LICENSE`.
