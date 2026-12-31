"""Compare opaque, ordered receipts from a disposable two-device MyPass pair."""
import argparse
from pathlib import Path
import re

STAGES = ("baseline", "android", "linux", "reopen")
STATUS = r"KV_OK local=1 remote=1 tag=([a-f0-9]{24})"


def tag(data, android):
    if len(data) > 2048:
        raise ValueError("Oversized receipt")
    if android:
        # Accept only a successful ordered broadcast with a single fixed result.
        pattern = (r'(?:Broadcasting: Intent \{[^\r\n]+\}\r?\n)?'
                   r'Broadcast completed: result=0, data="' + STATUS + '"')
    else:
        pattern = STATUS
    match = re.fullmatch(pattern, data.strip())
    if not match:
        raise ValueError("Expected two writers and a complete MyPass receipt")
    return match.group(1)


def verify(read):
    tags = []
    for stage in STAGES:
        mobile = tag(read(stage, "android"), True)
        desktop = tag(read(stage, "linux"), False)
        if desktop != mobile:
            raise ValueError(f"{stage}: inboxes differ")
        if stage == "reopen":
            if mobile != tags[-1]:
                raise ValueError("Reopen changed a settled snapshot")
        elif mobile in tags:
            raise ValueError(f"{stage}: stale encrypted snapshot")
        tags.append(mobile)
    return tags


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()

    def read(stage, platform):
        with (args.directory / f"{stage}.{platform}").open(encoding="ascii") as stream:
            return stream.read(2049)

    try:
        values = verify(read)
    except (ValueError, OSError) as error:
        raise SystemExit(f"Receipt check failed: {error}") from None
    for phase, value in zip(STAGES, values):
        print(phase, value)
    print("PASS two changed, matching ciphertext sets and stable reopen. Check item merges separately.")
