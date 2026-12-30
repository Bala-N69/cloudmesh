"""Scan an explicit manifest of Terraform and Kubernetes JSON files offline."""
import argparse
import json
from pathlib import Path
import sys

from .cli import (SEVERITY_RANK, markdown_cell, markdown_report, sarif_report, terminal_text,
                  reject_duplicate_keys, reject_nonfinite_constant, parse_finite_float, scan_file)


def load_inputs(manifest, input_root=None):
    root = Path(input_root).resolve() if input_root is not None else None
    if root is not None and not root.is_dir():
        raise ValueError("Batch input root must be an existing directory")
    with manifest.open(encoding="utf-8") as stream:
        document = json.load(stream, object_pairs_hook=reject_duplicate_keys,
                             parse_constant=reject_nonfinite_constant,
                             parse_float=parse_finite_float)
    if not isinstance(document, dict) or set(document) != {"inputs"}:
        raise ValueError("Batch manifest must contain only an inputs list")
    entries = document["inputs"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("Batch inputs must be a nonempty list")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"path", "kind"}:
            raise ValueError("Each batch input requires exactly path and kind")
        source, kind = entry["path"], entry["kind"]
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Batch path must be a nonempty string")
        if kind not in ("terraform", "kubernetes"):
            raise ValueError("Batch kind must be terraform or kubernetes")
        path = (manifest.parent / source).resolve()
        if root is not None:
            try:
                path.relative_to(root)
            except ValueError:
                raise ValueError(f"Batch input {source!r} is outside the input root") from None
        if path in seen:
            raise ValueError("Batch manifest contains a duplicate input path")
        seen.add(path)
        result.append((source, kind, path))
    return result


def scan_batch(manifest, check_resource_budgets=False, input_root=None):
    reports = []
    for source, kind, path in load_inputs(manifest, input_root=input_root):
        try:
            findings = scan_file(path, kind, check_resource_budgets=check_resource_budgets)
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
            raise ValueError(f"Input {source!r} could not be scanned: {error}") from error
        reports.append((source, kind, findings))
    return reports


def main():
    parser = argparse.ArgumentParser(description="Scan an explicit batch of GCP plans and Kubernetes JSON.")
    parser.add_argument("manifest", type=Path, help="JSON manifest listing input paths and kinds")
    parser.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    parser.add_argument("--source-root", type=Path, help="Emit SARIF paths relative to this directory")
    parser.add_argument("--input-root", type=Path,
                        help="Reject batch input paths resolving outside this directory")
    parser.add_argument("--fail-on", choices=("none", "medium", "high"), default="none")
    parser.add_argument("--check-resource-budgets", action="store_true",
                        help="Review explicit budgets in Kubernetes inputs only")
    args = parser.parse_args()
    if args.source_root is not None and args.format != "sarif":
        parser.error("--source-root requires --format sarif")
    try:
        reports = scan_batch(args.manifest, check_resource_budgets=args.check_resource_budgets,
                             input_root=args.input_root)
        if args.format == "sarif":
            sarif_inputs = [(str(args.manifest.parent / source), kind, findings)
                            for source, kind, findings in reports]
            report = sarif_report(sarif_inputs, args.fail_on, args.source_root)
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
        print(f"CloudMesh Sentinel: unable to scan batch: {error}", file=sys.stderr)
        return 2

    all_findings = [finding for _, _, findings in reports for finding in findings]
    blocked = args.fail_on != "none" and any(
        SEVERITY_RANK[level] >= SEVERITY_RANK[args.fail_on.upper()]
        for level, _, _ in all_findings)
    summary = {"files": len(reports), "total": len(all_findings), **{
        level: sum(severity == level for severity, _, _ in all_findings) for level in SEVERITY_RANK}}
    if args.format == "sarif":
        print(json.dumps(report, indent=2))
    elif args.format == "json":
        print(json.dumps({"schema_version": 1, "report_type": "batch", "summary": summary,
            "fail_on": args.fail_on, "gate": "informational" if args.fail_on == "none" else ("fail" if blocked else "pass"),
            "files": [{"source": source, "kind": kind, "findings": [
                {"severity": level, "address": address, "message": message}
                for level, address, message in findings]} for source, kind, findings in reports]}, indent=2))
    elif args.format == "markdown":
        print("# CloudMesh Sentinel batch report\n")
        print(f"Files scanned: {len(reports)}\n")
        gate = "Informational" if args.fail_on == "none" else ("FAIL" if blocked else "PASS")
        print(f"Gate: {gate} (threshold: {args.fail_on})\n")
        print("| Total | HIGH | MEDIUM |\n| --- | --- | --- |")
        print(f"| {summary['total']} | {summary['HIGH']} | {summary['MEDIUM']} |")
        for source, kind, findings in reports:
            print(f"\n## {markdown_cell(source)} ({kind})\n")
            section = markdown_report(findings, args.fail_on)
            print(section.replace("# CloudMesh Sentinel report\n", "", 1)
                  .replace("## Findings", "### Findings").lstrip())
    else:
        print(f"CloudMesh Sentinel: {len(reports)} file(s), {len(all_findings)} finding(s)\n")
        print("Gate: " + ("informational" if args.fail_on == "none" else ("FAIL" if blocked else "PASS")))
        for source, kind, findings in reports:
            print(f"\nSource: {source!r} ({kind}) — {len(findings)} finding(s)")
            for level, address, message in findings:
                print(f"[{level}] {terminal_text(address)}\n  {terminal_text(message)}")
    return int(blocked)


if __name__ == "__main__":
    sys.exit(main())
