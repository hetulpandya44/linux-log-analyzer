from __future__ import annotations

import argparse
from pathlib import Path

from .core import OUTPUT_DIR, run_analysis, save_csv, save_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze auth.log or syslog files for simple login anomalies.",
    )
    parser.add_argument(
        "--log-file",
        default="logs/samples/auth.log.sample",
        help="Path to the log file you want to analyze.",
    )
    parser.add_argument(
        "--log-type",
        choices=("auto", "auth", "syslog"),
        default="auto",
        help="Select a log type or let the analyzer decide automatically.",
    )
    parser.add_argument(
        "--keywords",
        default="",
        help="Comma-separated keywords to highlight, for example error,sudo,passwd",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Choose console output format.",
    )
    parser.add_argument(
        "--save",
        help="Optional path to save the summary report. If omitted, a file is written to the output folder.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Also save a CSV file containing the detected threats.",
    )
    return parser


def _default_output_path(report_format: str) -> Path:
    extension = "json" if report_format == "json" else "txt"
    return OUTPUT_DIR / f"log-summary.{extension}"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        results = run_analysis(
            args.log_file,
            log_type=args.log_type,
            keywords=args.keywords,
        )

        if args.format == "json":
            import json

            output_text = json.dumps(results, indent=2)
        else:
            from .core import format_report_as_text

            output_text = format_report_as_text(results)

        print(output_text)

        save_path = Path(args.save) if args.save else _default_output_path(args.format)
        save_report(results, save_path, report_format=args.format)

        if args.csv:
            csv_path = save_csv(results["threats"])
            if csv_path:
                print(f"\nCSV saved to: {csv_path}")

        return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
