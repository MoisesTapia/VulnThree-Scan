"""Database models for VulnThree web portal."""

from web.models.user import User, APIToken  # noqa: F401
from web.models.scan import Scan, ScanResult  # noqa: F401
from web.models.scan_job import ScanJob  # noqa: F401
from web.models.report import Report  # noqa: F401
from web.models.ai_analysis import AIAnalysis  # noqa: F401
from web.models.settings import AppSetting  # noqa: F401
from web.models.inspector import InspectorSync  # noqa: F401
