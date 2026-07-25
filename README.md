# Corporate Asset Enumerator

> Multi-threaded OSINT tool to map corporate attack surface: ASN/IP ranges, SSL certificate domains, GitHub orgs/members, job postings, and inferred tech stacks.

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Author:** [DecryptiousOnGH](https://github.com/DecryptiousOnGH)  
**Version:** 1.0.0

---

## Features

- **ASN / IP Ranges** — Queries BGPView and PeeringDB for Autonomous Systems and IP prefixes
- **SSL Certificate Transparency** — Pulls domains from crt.sh and CertSpotter logs
- **GitHub Intelligence** — Discovers orgs, public members, and leaked tech stacks from repos
- **Job Posting Scraping** — Extracts technology mentions from Indeed and LinkedIn job listings
- **Email Permutations** — Generates common email patterns from discovered domains
- **Multi-threaded** — All modules run concurrently for speed
- **Export Formats** — JSON, CSV, and dark-themed HTML reports

---

## Installation

```bash
git clone https://github.com/DecryptiousOnGH/corporate-asset-enumerator.git
cd corporate-asset-enumerator
pip install -r requirements.txt
```

---

## Usage

### Basic Scan

```bash
python asset_enum.py -c "Tesla Inc"
```

### With GitHub Token (Recommended)

```bash
python asset_enum.py -c "Stripe" --github-token ghp_xxxxxxxxxxxx
```

### Export Reports

```bash
# HTML report
python asset_enum.py -c "Cloudflare" -o report.html --format html

# JSON output
python asset_enum.py -c "Meta" -o results.json

# CSV output
python asset_enum.py -c "Netflix" -o results.csv --format csv
```

### Advanced Options

```bash
python asset_enum.py -c "Uber" \
    -t 30 \
    --timeout 25 \
    --github-token ghp_xxx \
    -o report.html \
    --format html
```

| Flag | Description |
|------|-------------|
| `-c, --company` | Company name to enumerate *(required)* |
| `-t, --threads` | Concurrent threads (default: 15) |
| `--timeout` | Request timeout in seconds (default: 20) |
| `--github-token` | GitHub PAT for higher API rate limits |
| `-o, --output` | Output file path |
| `--format` | Output format: `json`, `csv`, `html` (default: json) |
| `--no-banner` | Suppress ASCII banner |

---

## Data Sources

| Module | Sources |
|--------|---------|
| ASN / IP | [BGPView API](https://bgpview.io/), [PeeringDB API](https://www.peeringdb.com/) |
| SSL Certs | [crt.sh](https://crt.sh/), [CertSpotter](https://sslmate.com/certspotter/) |
| GitHub | [GitHub REST API](https://docs.github.com/en/rest) |
| Jobs | Indeed RSS, LinkedIn public search |

---

## Output Structure

```json
{
  "company": "Example Corp",
  "timestamp": "2026-07-25T19:40:00Z",
  "asn_ranges": [...],
  "ssl_cert_domains": [...],
  "github_orgs": [...],
  "github_members": [...],
  "job_postings": [...],
  "emails": [...],
  "technologies": ["Python", "AWS", "Kubernetes", "React"]
}
```

---

## Legal & Ethical Use

**For authorized security research and bug bounty programs only.** Only enumerate companies you own or have explicit permission to test.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

> *"Know the target before you touch it."* — DecryptiousOnGH
