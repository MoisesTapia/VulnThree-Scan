"""Read-only inventory of legacy report paths referenced in metadata."""

import stat
from pathlib import Path

from web.models.report import Report


def legacy_report_inventory(root: Path):
    root = root.resolve(strict=True)
    records = Report.query.filter(Report.file_path.isnot(None)).order_by(Report.id).yield_per(100)
    for report in records:
        item = {
            "report_id": report.id,
            "scan_id": report.scan_id,
            "format": report.format,
            "path": report.file_path,
        }
        try:
            path = Path(report.file_path)
            resolved = (root / path).resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                item["status"] = "outside_root"
            else:
                try:
                    mode = resolved.stat().st_mode
                except FileNotFoundError:
                    item["status"] = "missing"
                else:
                    item["status"] = "present" if stat.S_ISREG(mode) else "not_regular_file"
        except (OSError, RuntimeError, ValueError) as exc:
            item["status"] = "error"
            item["error"] = str(exc)
        yield item
