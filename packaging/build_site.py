#!/usr/bin/env python3
"""안내 페이지를 만든다: build_site.py <site 폴더> <gh-pages 폴더>. 버전은 APT 저장소의 색인에서 읽는다."""
import html
import os
import re
import shutil
import sys
from pathlib import Path


def packages(index):
    """색인에서 패키지마다 가장 새 버전의 항목을 고른다."""
    newest = {}
    for block in index.read_text(encoding="utf-8").split("\n\n"):
        item = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", block, re.M))
        if item:
            order = [int(n) for n in re.findall(r"\d+", item["Version"])]
            if item["Package"] not in newest or order > newest[item["Package"]][0]:
                newest[item["Package"]] = (order, item)
    return [item for _, (_, item) in sorted(newest.items(), reverse=True)]


def main(source, pages):
    items = packages(pages / "repo/dists/stable/main/binary-all/Packages")
    rows = "".join(
        f'<tr><td><a href="repo/{html.escape(p["Filename"])}">{html.escape(Path(p["Filename"]).name)}</a></td>'
        f'<td>{int(p["Size"]) / 1024:,.0f} KB</td><td><code>{html.escape(p["SHA256"])}</code></td></tr>' for p in items)
    values = {"VERSION": items[0]["Version"], "PACKAGES": rows,
              "FINGERPRINT": re.sub(r"(.{4})(?!$)", r"\1 ", os.environ["FINGERPRINT"])}
    for path in source.iterdir():
        if path.suffix in (".html", ".sh", ".css", ".js"):
            text = re.sub(r"\{\{([A-Z]+)\}\}", lambda m: values[m.group(1)], path.read_text(encoding="utf-8"))
            (pages / path.name).write_text(text, encoding="utf-8")
        else:
            shutil.copyfile(path, pages / path.name)
    (pages / "images").mkdir(exist_ok=True)
    for name in set(re.findall(r'images/([\w-]+\.png)', (source / "index.html").read_text(encoding="utf-8"))):
        shutil.copyfile(source.parent / "docs/images" / name, pages / "images" / name)  # README와 같은 그림


if __name__ == "__main__":
    if len(sys.argv) != 3 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
