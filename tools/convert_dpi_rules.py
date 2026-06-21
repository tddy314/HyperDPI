import argparse
import re
from pathlib import Path

from openpyxl import load_workbook


DEFAULT_GROUPS = {
    "fg_l7_http_default",
    "fg_l7_https_default",
}


def hostname_regex(hostname: str, traffic: str) -> str:
    if hostname.startswith("*."):
        domain = re.escape(hostname[2:])
        host_pattern = rf"(?:[^./:]+\.)*{domain}"
    else:
        host_pattern = re.escape(hostname)

    if traffic == "HTTP":
        return rf"^http://{host_pattern}(?::[0-9]+)?(?:/.*)?$"

    return rf"^{host_pattern}$"


def uri_regex(uri: str) -> str:
    return "^" + re.escape(uri).replace(r"\*", ".*") + "$"


def read_group_priorities(sheet) -> dict[str, int]:
    priorities = {}

    for row in range(3, sheet.max_row + 1):
        priority = sheet.cell(row, 9).value
        group = sheet.cell(row, 10).value

        if priority is None or group is None:
            continue

        priorities[str(group).strip()] = int(priority)

    return priorities


def convert(input_path: Path, output_path: Path) -> int:
    workbook = load_workbook(input_path, data_only=True, read_only=True)
    sheet = workbook["DPI_rule"]
    priorities = read_group_priorities(sheet)
    output_lines = [
        "# Traffic,Regex,Action,Priority,l7-filter,l7-filter-group"
    ]
    rule_count = 0

    for row in range(2, sheet.max_row + 1):
        filter_name = sheet.cell(row, 2).value
        filter_group = sheet.cell(row, 3).value
        hostname = sheet.cell(row, 4).value
        l7_uri = sheet.cell(row, 5).value

        if filter_name is None or filter_group is None:
            continue

        filter_name = str(filter_name).strip()
        filter_group = str(filter_group).strip()

        if filter_group in DEFAULT_GROUPS:
            continue

        if filter_group not in priorities:
            raise ValueError(
                f"Missing priority for group {filter_group}"
            )

        priority = priorities[filter_group]
        action = "DROP"

        if hostname not in (None, "NA", "N/A", "*"):
            hostname = str(hostname).strip()

            for traffic in ("HTTP", "HTTPS"):
                regex = hostname_regex(hostname, traffic)
                output_lines.append(
                    f"{traffic},{regex},{action},{priority},"
                    f"{filter_name},{filter_group}"
                )
                rule_count += 1

        if l7_uri not in (None, "NA", "N/A", "http://*"):
            regex = uri_regex(str(l7_uri).strip())
            output_lines.append(
                f"HTTP,{regex},{action},{priority},"
                f"{filter_name},{filter_group}"
            )
            rule_count += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(output_lines) + "\n", encoding="utf-8")
    return rule_count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert the DPI_rule Excel sheet to patterns.txt"
    )
    parser.add_argument("input", type=Path)
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("configs/patterns.txt"),
    )
    args = parser.parse_args()

    count = convert(args.input, args.output)
    print(f"Wrote {count} patterns to {args.output}")


if __name__ == "__main__":
    main()
