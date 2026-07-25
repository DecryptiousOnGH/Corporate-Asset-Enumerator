#!/usr/bin/env python3
"""
Corporate Asset Enumerator
Author: DecryptiousOnGH
Enumerate corporate attack surface: ASN/IP ranges, SSL certs, GitHub orgs, job postings.
"""

import argparse
import csv
import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = r"""
   _____             _                    _             _   _               _____         _   _             
  / ____|           | |                  | |           | | (_)             |  ___|       | | (_)            
 | |     ___  _ __  | |_ ___  _ __   __ _| |_ ___  __ _| |_ _  ___  _ __   | |__ ___  ___| |_ _ _ __   __ _ 
 | |    / _ \| '_ \ | __/ _ \| '_ \ / _` | __/ _ \/ _` | __| |/ _ \| '_ \  |  __/ _ \/ __| __| | '_ \ / _` |
 | |___| (_) | | | || || (_) | |_) | (_| | ||  __/ (_| | |_| | (_) | | | | | | |  __/\__ \ |_| | | | | (_| |
  \_____\___/|_| |_| \__\___/| .__/ \__,_|\__\___|\__,_|\__|_|\___/|_| |_| |_|  \___||___/\__|_|_| |_|\__, |
                               | |                                                                    __/ |
                               |_|                                                                   |___/ 

                    Corporate Asset Enumerator v1.0.0 | By DecryptiousOnGH
"""


class CorporateEnumerator:
    def __init__(self, company_name, threads=15, timeout=20, github_token=None):
        self.company = company_name
        self.threads = threads
        self.timeout = timeout
        self.github_token = github_token
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "application/json",
        })
        if github_token:
            self.session.headers.update({"Authorization": f"token {github_token}"})

        self.results = {
            "company": company_name,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "asn_ranges": [],
            "ssl_cert_domains": [],
            "github_orgs": [],
            "github_members": [],
            "job_postings": [],
            "emails": [],
            "technologies": set(),
        }

    def _get_asn_ranges(self):
        print(f"{Fore.CYAN}[*] Querying ASN/IP ranges for '{self.company}'...{Style.RESET_ALL}")
        found = []
        try:
            search_url = f"https://api.bgpview.io/search?query_term={requests.utils.quote(self.company)}"
            resp = self.session.get(search_url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "ok":
                    for result in data.get("data", {}).get("asns", []):
                        found.append({
                            "type": "ASN",
                            "value": f"AS{result.get('asn')}",
                            "name": result.get("name", ""),
                            "description": result.get("description", ""),
                            "country": result.get("country_code", ""),
                            "source": "BGPView"
                        })
                    for result in data.get("data", {}).get("ipv4_prefixes", []):
                        found.append({
                            "type": "IPv4",
                            "value": result.get("prefix"),
                            "name": result.get("name", ""),
                            "description": result.get("description", ""),
                            "country": result.get("country_code", ""),
                            "source": "BGPView"
                        })
                    for result in data.get("data", {}).get("ipv6_prefixes", []):
                        found.append({
                            "type": "IPv6",
                            "value": result.get("prefix"),
                            "name": result.get("name", ""),
                            "description": result.get("description", ""),
                            "country": result.get("country_code", ""),
                            "source": "BGPView"
                        })
        except Exception as e:
            print(f"{Fore.YELLOW}[!] BGPView error: {e}{Style.RESET_ALL}")

        try:
            pdb_url = f"https://www.peeringdb.com/api/net?depth=1&name__contains={requests.utils.quote(self.company)}"
            resp = self.session.get(pdb_url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                for net in data.get("data", []):
                    if net.get("asn"):
                        found.append({
                            "type": "ASN",
                            "value": f"AS{net['asn']}",
                            "name": net.get("name", ""),
                            "description": net.get("notes", "")[:200],
                            "country": net.get("country", ""),
                            "source": "PeeringDB"
                        })
        except Exception as e:
            print(f"{Fore.YELLOW}[!] PeeringDB error: {e}{Style.RESET_ALL}")

        self.results["asn_ranges"] = found
        print(f"{Fore.GREEN}[+] Found {len(found)} ASN/IP entries{Style.RESET_ALL}")

    def _get_ssl_certs(self):
        print(f"{Fore.CYAN}[*] Querying certificate transparency logs...{Style.RESET_ALL}")
        domains = set()
        try:
            url = f"https://crt.sh/?q=%.{requests.utils.quote(self.company)}&output=json"
            resp = self.session.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    name = entry.get("name_value", "").strip().lower()
                    if name:
                        domains.add(name)
        except Exception as e:
            print(f"{Fore.YELLOW}[!] crt.sh error: {e}{Style.RESET_ALL}")

        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={requests.utils.quote(self.company)}&include_subdomains=true&expand=dns_names"
            resp = self.session.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    for dns in entry.get("dns_names", []):
                        domains.add(dns.lower())
        except Exception as e:
            print(f"{Fore.YELLOW}[!] CertSpotter error: {e}{Style.RESET_ALL}")

        self.results["ssl_cert_domains"] = sorted(list(domains))
        print(f"{Fore.GREEN}[+] Found {len(domains)} unique domains from SSL certs{Style.RESET_ALL}")

    def _get_github_data(self):
        print(f"{Fore.CYAN}[*] Searching GitHub for orgs and members...{Style.RESET_ALL}")
        orgs = []
        members = []

        try:
            search_url = f"https://api.github.com/search/users?q=type:org+{requests.utils.quote(self.company)}"
            resp = self.session.get(search_url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                for item in data.get("items", [])[:10]:
                    orgs.append({
                        "login": item.get("login"),
                        "url": item.get("html_url"),
                        "avatar": item.get("avatar_url"),
                        "type": item.get("type"),
                        "source": "GitHub Search"
                    })

                    members_url = f"https://api.github.com/orgs/{item['login']}/public_members"
                    m_resp = self.session.get(members_url, timeout=self.timeout)
                    if m_resp.status_code == 200:
                        for m in m_resp.json():
                            members.append({
                                "login": m.get("login"),
                                "url": m.get("html_url"),
                                "org": item.get("login"),
                                "source": "GitHub Org Members"
                            })
                            repos_url = f"https://api.github.com/users/{m['login']}/repos?per_page=5"
                            r_resp = self.session.get(repos_url, timeout=self.timeout)
                            if r_resp.status_code == 200:
                                for repo in r_resp.json():
                                    if repo.get("language"):
                                        self.results["technologies"].add(repo["language"])

            repo_search = f"https://api.github.com/search/repositories?q=org:{requests.utils.quote(self.company)}&per_page=10"
            r_resp = self.session.get(repo_search, timeout=self.timeout)
            if r_resp.status_code == 200:
                for repo in r_resp.json().get("items", []):
                    if repo.get("language"):
                        self.results["technologies"].add(repo["language"])

        except Exception as e:
            print(f"{Fore.YELLOW}[!] GitHub error: {e}{Style.RESET_ALL}")

        self.results["github_orgs"] = orgs
        self.results["github_members"] = members
        print(f"{Fore.GREEN}[+] Found {len(orgs)} orgs, {len(members)} members{Style.RESET_ALL}")

    def _get_job_postings(self):
        print(f"{Fore.CYAN}[*] Scraping job postings for tech stack leakage...{Style.RESET_ALL}")
        jobs = []
        tech_keywords = [
            "python", "java", "javascript", "typescript", "go", "golang", "rust", "c++", "c#",
            "ruby", "php", "kotlin", "swift", "scala", "perl", "lua",
            "react", "angular", "vue", "svelte", "next.js", "nuxt",
            "node.js", "django", "flask", "fastapi", "spring", "laravel",
            "aws", "azure", "gcp", "docker", "kubernetes", "terraform",
            "jenkins", "gitlab", "github actions", "circleci",
            "mysql", "postgresql", "mongodb", "redis", "elasticsearch",
            "kafka", "rabbitmq", "graphql", "rest", "grpc",
            "linux", "windows", "macos", "bash", "powershell",
            "splunk", "elk", "datadog", "new relic", "prometheus",
            "ansible", "puppet", "chef", "saltstack",
            "salesforce", "sap", "oracle", "dynamics",
        ]

        try:
            search_terms = [self.company, self.company.replace(" ", "+")]
            for term in search_terms[:1]:
                try:
                    url = f"https://www.indeed.com/rss?q={requests.utils.quote(term)}"
                    resp = self.session.get(url, timeout=self.timeout)
                    if resp.status_code == 200:
                        content = resp.text.lower()
                        for tech in tech_keywords:
                            if tech in content:
                                self.results["technologies"].add(tech)
                        titles = re.findall(r"<title>([^<]+)</title>", resp.text)
                        for t in titles[1:]:
                            jobs.append({
                                "title": t.strip(),
                                "source": "Indeed RSS",
                                "company_match": self.company.lower() in t.lower()
                            })
                except:
                    pass

            try:
                li_url = f"https://www.linkedin.com/jobs/search?keywords={requests.utils.quote(self.company)}"
                resp = self.session.get(li_url, timeout=self.timeout)
                if resp.status_code == 200:
                    titles = re.findall(r'"title":"([^"]{10,100})"', resp.text)
                    for t in set(titles[:20]):
                        jobs.append({
                            "title": t,
                            "source": "LinkedIn",
                            "company_match": True
                        })
                    content = resp.text.lower()
                    for tech in tech_keywords:
                        if tech in content:
                            self.results["technologies"].add(tech)
            except:
                pass

        except Exception as e:
            print(f"{Fore.YELLOW}[!] Job scraping error: {e}{Style.RESET_ALL}")

        self.results["job_postings"] = jobs[:30]
        print(f"{Fore.GREEN}[+] Found {len(jobs)} job postings, {len(self.results['technologies'])} tech mentions{Style.RESET_ALL}")

    def _extract_emails(self):
        print(f"{Fore.CYAN}[*] Extracting email patterns...{Style.RESET_ALL}")
        emails = set()
        for domain in self.results["ssl_cert_domains"][:50]:
            patterns = [
                f"security@{domain}",
                f"admin@{domain}",
                f"info@{domain}",
                f"contact@{domain}",
                f"support@{domain}",
                f"noreply@{domain}",
            ]
            for e in patterns:
                emails.add(e)
        self.results["emails"] = sorted(list(emails))
        print(f"{Fore.GREEN}[+] Generated {len(emails)} email permutations{Style.RESET_ALL}")

    def enumerate(self):
        print(BANNER)
        print(f"{Fore.CYAN}[*] Target Company: {self.company}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Threads: {self.threads} | Timeout: {self.timeout}s{Style.RESET_ALL}")
        if self.github_token:
            print(f"{Fore.CYAN}[*] GitHub API: Authenticated{Style.RESET_ALL}")
        print("-" * 80)

        tasks = [
            self._get_asn_ranges,
            self._get_ssl_certs,
            self._get_github_data,
            self._get_job_postings,
        ]

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(t): t.__name__ for t in tasks}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    print(f"{Fore.RED}[!] Task failed: {e}{Style.RESET_ALL}")

        self._extract_emails()
        return self.results

    def export_json(self, filepath):
        data = dict(self.results)
        data["technologies"] = sorted(list(data["technologies"]))
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        print(f"{Fore.GREEN}[+] Exported JSON: {filepath}{Style.RESET_ALL}")

    def export_csv(self, filepath):
        rows = []
        for item in self.results["asn_ranges"]:
            rows.append({"category": "ASN/IP", "type": item["type"], "value": item["value"], "source": item["source"]})
        for domain in self.results["ssl_cert_domains"]:
            rows.append({"category": "SSL Domain", "type": "Domain", "value": domain, "source": "Certificate Transparency"})
        for org in self.results["github_orgs"]:
            rows.append({"category": "GitHub Org", "type": "Organization", "value": org["login"], "source": org["source"]})
        for member in self.results["github_members"]:
            rows.append({"category": "GitHub Member", "type": "User", "value": member["login"], "source": member["source"]})
        for job in self.results["job_postings"]:
            rows.append({"category": "Job Posting", "type": "Job", "value": job["title"], "source": job["source"]})
        for email in self.results["emails"]:
            rows.append({"category": "Email", "type": "Email", "value": email, "source": "Generated"})

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["category", "type", "value", "source"])
            writer.writeheader()
            writer.writerows(rows)
        print(f"{Fore.GREEN}[+] Exported CSV: {filepath}{Style.RESET_ALL}")

    def export_html(self, filepath):
        techs = sorted(list(self.results["technologies"]))

        asn_rows = ""
        for item in self.results["asn_ranges"]:
            asn_rows += '<tr><td><span class="badge badge-info">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>
' % (
                item["type"], item["value"], item.get("name",""), item.get("country",""), item["source"]
            )

        ssl_rows = ""
        for i, domain in enumerate(self.results["ssl_cert_domains"]):
            ssl_rows += '<tr><td>%d</td><td>%s</td></tr>
' % (i+1, domain)

        org_rows = ""
        for org in self.results["github_orgs"]:
            org_rows += '<tr><td>%s</td><td><a href="%s" style="color:#58a6ff">%s</a></td><td>%s</td></tr>
' % (
                org["login"], org["url"], org["url"], org["type"]
            )

        member_rows = ""
        for m in self.results["github_members"]:
            member_rows += '<tr><td>%s</td><td>%s</td><td><a href="%s" style="color:#58a6ff">%s</a></td></tr>
' % (
                m["login"], m["org"], m["url"], m["url"]
            )

        job_rows = ""
        for job in self.results["job_postings"]:
            job_rows += '<tr><td>%s</td><td>%s</td></tr>
' % (job["title"], job["source"])

        email_rows = ""
        for email in self.results["emails"]:
            email_rows += '<tr><td>%s</td></tr>
' % email

        tech_badges = " ".join('<span class="badge">%s</span>' % t for t in techs)

        html = """<!DOCTYPE html>
<html>
<head>
    <title>Corporate Asset Enumerator Report</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 20px; }
        h1 { color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 10px; }
        h2 { color: #79c0ff; margin-top: 30px; border-bottom: 1px solid #21262d; padding-bottom: 5px; }
        .meta { color: #8b949e; font-size: 0.9em; margin-bottom: 20px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th { background: #161b22; color: #58a6ff; padding: 10px; text-align: left; border-bottom: 2px solid #30363d; }
        td { padding: 8px; border-bottom: 1px solid #21262d; word-break: break-all; }
        tr:hover { background: #161b22; }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.8em; margin: 2px; background: #238636; color: white; }
        .badge-info { background: #1f6feb; }
        .badge-warn { background: #d29922; }
        .badge-critical { background: #da3633; }
        .stats { display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }
        .stat-box { background: #161b22; padding: 15px 20px; border-radius: 8px; border: 1px solid #30363d; min-width: 120px; text-align: center; }
        .stat-num { font-size: 1.8em; font-weight: bold; color: #58a6ff; }
        .stat-label { font-size: 0.85em; color: #8b949e; margin-top: 5px; }
        a { color: #58a6ff; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <h1>Corporate Asset Enumerator Report</h1>
    <div class="meta">
        Company: <b>%s</b> | Generated: %s | By DecryptiousOnGH
    </div>

    <div class="stats">
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">ASN/IP Entries</div></div>
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">SSL Domains</div></div>
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">GitHub Orgs</div></div>
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">GitHub Members</div></div>
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">Job Postings</div></div>
        <div class="stat-box"><div class="stat-num">%d</div><div class="stat-label">Technologies</div></div>
    </div>

    <h2>Technologies Detected</h2>
    <div>%s</div>

    <h2>ASN / IP Ranges</h2>
    <table>
        <tr><th>Type</th><th>Value</th><th>Name</th><th>Country</th><th>Source</th></tr>
        %s
    </table>

    <h2>SSL Certificate Domains</h2>
    <table>
        <tr><th>#</th><th>Domain</th></tr>
        %s
    </table>

    <h2>GitHub Organizations</h2>
    <table>
        <tr><th>Organization</th><th>URL</th><th>Type</th></tr>
        %s
    </table>

    <h2>GitHub Members</h2>
    <table>
        <tr><th>User</th><th>Organization</th><th>URL</th></tr>
        %s
    </table>

    <h2>Job Postings</h2>
    <table>
        <tr><th>Title</th><th>Source</th></tr>
        %s
    </table>

    <h2>Email Permutations</h2>
    <table>
        <tr><th>Email</th></tr>
        %s
    </table>
</body>
</html>""" % (
            self.company, self.results["timestamp"],
            len(self.results["asn_ranges"]),
            len(self.results["ssl_cert_domains"]),
            len(self.results["github_orgs"]),
            len(self.results["github_members"]),
            len(self.results["job_postings"]),
            len(techs),
            tech_badges,
            asn_rows, ssl_rows, org_rows, member_rows, job_rows, email_rows
        )

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"{Fore.GREEN}[+] Exported HTML: {filepath}{Style.RESET_ALL}")

    def print_summary(self):
        print("\n" + "=" * 80)
        print(f"{Fore.CYAN}[*] ENUMERATION SUMMARY{Style.RESET_ALL}")
        print("=" * 80)
        print(f"  {Fore.GREEN}ASN/IP Ranges:     {len(self.results['asn_ranges'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}SSL Domains:       {len(self.results['ssl_cert_domains'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}GitHub Orgs:       {len(self.results['github_orgs'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}GitHub Members:    {len(self.results['github_members'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Job Postings:      {len(self.results['job_postings'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Technologies:      {len(self.results['technologies'])}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Email Permutations:{len(self.results['emails'])}{Style.RESET_ALL}")
        print("=" * 80)


def main():
    parser = argparse.ArgumentParser(
        description="Corporate Asset Enumerator - Map company attack surface",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python asset_enum.py -c "Tesla Inc"
  python asset_enum.py -c "Stripe" --github-token ghp_xxx -o report.html --format html
  python asset_enum.py -c "Cloudflare" -t 30 -o results.json
        """
    )
    parser.add_argument("-c", "--company", required=True, help="Company name to enumerate")
    parser.add_argument("-t", "--threads", type=int, default=15, help="Concurrent threads (default: 15)")
    parser.add_argument("--timeout", type=int, default=20, help="Request timeout (default: 20)")
    parser.add_argument("--github-token", help="GitHub personal access token for higher rate limits")
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument("--format", choices=["json", "csv", "html"], default="json", help="Output format")
    parser.add_argument("--no-banner", action="store_true", help="Suppress banner")

    args = parser.parse_args()

    enumerator = CorporateEnumerator(
        company_name=args.company,
        threads=args.threads,
        timeout=args.timeout,
        github_token=args.github_token
    )

    if args.no_banner:
        global BANNER
        BANNER = ""

    enumerator.enumerate()
    enumerator.print_summary()

    if args.output:
        if args.format == "json":
            enumerator.export_json(args.output)
        elif args.format == "csv":
            enumerator.export_csv(args.output)
        elif args.format == "html":
            enumerator.export_html(args.output)


if __name__ == "__main__":
    main()
