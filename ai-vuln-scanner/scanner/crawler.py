import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time

def crawl(target_url, max_pages=20):
    """Crawl a website and return all discovered URLs."""
    visited = set()
    to_visit = [target_url]
    base_domain = urlparse(target_url).netloc
    found_urls = []

    headers = {
        "User-Agent": "Mozilla/5.0 (SecurityScanner/1.0 Educational Research)"
    }

    print(f"[*] Starting crawl on: {target_url}")

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop(0)
        if url in visited:
            continue

        try:
            response = requests.get(url, headers=headers, timeout=5, verify=False)
            visited.add(url)
            found_urls.append(url)
            print(f"[+] Crawled: {url}")

            soup = BeautifulSoup(response.text, "html.parser")

            for tag in soup.find_all(["a", "form"]):
                href = tag.get("href") or tag.get("action")
                if not href:
                    continue
                full_url = urljoin(url, href)
                parsed = urlparse(full_url)

                # Stay on same domain
                if parsed.netloc == base_domain and full_url not in visited:
                    to_visit.append(full_url)

            time.sleep(0.3)  # polite delay

        except Exception as e:
            print(f"[-] Failed to crawl {url}: {e}")
            continue

    print(f"[*] Crawl complete. Found {len(found_urls)} URLs.")
    return found_urls
