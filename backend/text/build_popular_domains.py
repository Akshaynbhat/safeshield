"""Save the most popular registered domains, where the URL model's score is not counted.

    python -m backend.text.build_popular_domains [LIST_ID]

Why: the URL model learned from public datasets whose ordinary URLs are mostly US and European
sites. On genuine Indian URLs it gave Flipkart, BSNL and BESCOM pages high phishing scores. A domain
that is among the most visited on the web is very unlikely to be a throwaway phishing domain, so
the model is not counted there. Phishing on a hosting platform (a site on weebly.com or
github.io) is still scored, because platforms are compared per user site.

Source: the Tranco list (https://tranco-list.eu), a research ranking that combines several
providers, pinned by its list ID. Free to use; cite Le Pochat et al., NDSS 2019.
"""

from __future__ import annotations

import gzip
import sys

from backend.text.safe_http import safe_request
from backend.text.url_model import POPULAR_PATH, POPULAR_SIZE

DEFAULT_LIST_ID = "8PW6V"


def main() -> None:
    list_id = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_LIST_ID
    url = f"https://tranco-list.eu/download/{list_id}/{POPULAR_SIZE}"
    body = safe_request(url, timeout_s=60.0, max_bytes=20 * 1024 * 1024, max_redirects=3).body
    domains = [line.split(",", 1)[1].strip().casefold() for line in body.decode("utf-8", "replace").splitlines() if "," in line]
    header = f"# Tranco list {list_id}, top {len(domains)} registered domains. https://tranco-list.eu/list/{list_id}\n"
    POPULAR_PATH.write_bytes(gzip.compress((header + "\n".join(domains) + "\n").encode("utf-8"), mtime=0))
    print(f"Saved {len(domains)} domains to {POPULAR_PATH}")


if __name__ == "__main__":
    main()
