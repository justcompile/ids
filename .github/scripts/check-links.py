#!/usr/bin/env python3
"""Checks the links in the built documentation site, offline.

Links between pages must reach a page, and an anchor on it. Links to this
repository's files on GitHub (blob/main, tree/main) must name files that
exist. Other external links are not fetched.

Usage: check-links.py SITE_DIR REPO_DIR
"""
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO_URL = "https://github.com/justcompile/ids/"
# Where the site is served from (VitePress's `base`).
BASE = "/ids/"
SKIP = {"404.html"}


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])


def parse(path, cache={}):
    if path not in cache:
        p = Page()
        p.feed(path.read_text(encoding="utf-8"))
        cache[path] = p
    return cache[path]


def main(site, repo):
    site, repo = Path(site).resolve(), Path(repo).resolve()
    errors = []
    pages = [p for p in site.rglob("*.html") if p.name not in SKIP]
    for page in pages:
        for href in parse(page).links:
            where = f"{page.relative_to(site)}: {href}"
            if href.startswith(REPO_URL):
                kind, _, rest = href[len(REPO_URL):].partition("/")
                path = unquote(urlsplit(rest).path)
                if kind in ("blob", "tree", "edit") and path.startswith("main/"):
                    if not (repo / path[len("main/"):]).exists():
                        errors.append(f"{where}: no such file in the repository")
                continue
            url = urlsplit(href)
            if url.scheme or href.startswith("//"):
                continue
            path = unquote(url.path)
            if not path:
                target = page
            elif path.startswith(BASE):
                target = site / path[len(BASE):]
            elif path.startswith("/"):
                errors.append(f"{where}: outside the site's base {BASE}")
                continue
            else:
                target = (page.parent / path).resolve()
            if target.is_dir():
                target = target / "index.html"
            elif not target.exists() and target.with_name(target.name + ".html").exists():
                # Clean URLs: /ids/running/sensor is running/sensor.html.
                target = target.with_name(target.name + ".html")
            if not target.exists():
                errors.append(f"{where}: no such page")
            elif url.fragment and target.suffix == ".html" and unquote(url.fragment) not in parse(target).ids:
                errors.append(f"{where}: no such anchor")
    for e in errors:
        print(e)
    print(f"checked {len(pages)} pages: {len(errors)} broken links")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
