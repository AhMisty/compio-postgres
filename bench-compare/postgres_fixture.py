"""供宿主机上的 Docker 验证入口读取仓库声明的 PostgreSQL 夹具镜像。"""

from pathlib import Path
import re


def image():
    source = Path(__file__).resolve().parents[1] / "scripts/postgres-image.txt"
    lines = source.read_text(encoding="ascii").splitlines()
    if len(lines) != 1 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*", lines[0]):
        raise ValueError("scripts/postgres-image.txt 须包含单个 Docker 镜像引用")
    return lines[0]
