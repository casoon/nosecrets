# Writes the synthetic repository that bench.sh and bench-compare.sh scan.
#
#   python3 scripts/bench-corpus.py <directory> <number of files> <file for the size in bytes>
import os, random, string, sys, zlib

root, count, bytes_file = sys.argv[1], int(sys.argv[2]), sys.argv[3]
written = 0
rng = random.Random(42)
words = ["config", "value", "handler", "request", "response", "buffer", "index", "client", "server",
         "parse", "render", "cache", "token_count", "retry", "timeout", "format", "stream", "queue"]
alnum = string.ascii_letters + string.digits

def ident():
    return "_".join(rng.choice(words) for _ in range(rng.randint(1, 3)))

def source_line():
    kind = rng.randint(0, 3)
    if kind == 0:
        return f"def {ident()}({ident()}, {ident()}):"
    if kind == 1:
        return f"    {ident()} = {ident()}({rng.randint(0, 9999)}, \"{ident()}\")"
    if kind == 2:
        return f"    return {ident()}[{rng.randint(0, 99)}] + {rng.randint(0, 99)}"
    return f"# {ident()} {ident()} {ident()}"

def config_line():
    return f"{ident()} = \"{ident()}-{rng.randint(0, 99999)}\""

def lock_line():
    digest = "".join(rng.choice(alnum + "+/") for _ in range(86))
    return f"  integrity sha512-{digest}=="

makers = [source_line, config_line, lock_line]
size = 10_000  # bytes per file, 2000 files give about 20 MB
for i in range(count):
    directory = os.path.join(root, f"pkg{i % 40:02d}", f"mod{i % 7}")
    os.makedirs(directory, exist_ok=True)
    make = makers[i % 3]
    lines, total = [], 0
    while total < size:
        line = make()
        lines.append(line)
        total += len(line) + 1
    text = "\n".join(lines) + "\n"
    written += len(text)
    with open(os.path.join(directory, f"file{i:04d}.txt"), "w") as handle:
        handle.write(text)

def github_suffix(body):
    """The checksum at the end of a GitHub token: CRC-32 in base62, six characters."""
    digits = string.digits + string.ascii_uppercase + string.ascii_lowercase
    value, suffix = zlib.crc32(body.encode()), ""
    for _ in range(6):
        value, digit = divmod(value, 62)
        suffix = digits[digit] + suffix
    return suffix

# 20 planted fake secrets, assembled from parts so this script holds no complete token.
for i in range(20):
    body = "".join(rng.choice(alnum) for _ in range(30))
    body += github_suffix(body)
    path = os.path.join(root, f"pkg{i:02d}", "mod0", f"file{i * 3:04d}.txt")
    with open(path, "a") as handle:
        handle.write("GITHUB_TOKEN = \"" + "ghp" + "_" + body + "\"\n")

with open(bytes_file, "w") as handle:
    handle.write(str(written))
