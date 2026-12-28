"""Open-source zero-dependency checker for external 152-FZ/156-FZ and SEO signals."""

from .checker import (
    BatchSummary,
    FormReport,
    SiteReport,
    aggregate_reports,
    analyze_html,
    check_robots_txt,
    check_site,
    normalize_target,
)

__all__ = [
    "BatchSummary",
    "FormReport",
    "SiteReport",
    "aggregate_reports",
    "analyze_html",
    "check_robots_txt",
    "check_site",
    "normalize_target",
]
__version__ = "0.1.0"
