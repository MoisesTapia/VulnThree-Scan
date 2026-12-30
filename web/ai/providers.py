"""AI provider abstraction and implementations.

Supports OpenAI, Google Gemini, and Anthropic Claude for vulnerability analysis.
Provider selection is controlled by an administrator in application settings.
"""

from abc import ABC, abstractmethod
from typing import Optional

from flask import current_app


# Prompt template for library-level analysis
LIBRARY_PROMPT_TEMPLATE = """You are a security analyst. Analyze the following vulnerability data for the package "{package_name}" and provide:
1. Risk Assessment: How critical is this for a typical project?
2. Impact Explanation: What could an attacker achieve by exploiting these vulnerabilities?
3. Remediation Steps: Concrete actions to fix or mitigate.

Vulnerabilities:
{vuln_details}

Respond with three clearly labeled sections: RISK ASSESSMENT, IMPACT EXPLANATION, and REMEDIATION STEPS."""

# Prompt template for full-report analysis
REPORT_PROMPT_TEMPLATE = """You are a security analyst. Analyze the following scan report summary and provide:
1. Risk Assessment: Overall security posture based on these findings.
2. Impact Explanation: The combined risk these vulnerabilities pose.
3. Remediation Steps: Prioritized actions to improve security.

Scan Summary:
- Total packages scanned: {total_packages}
- Total vulnerabilities: {total_vulnerabilities}
- Critical: {critical_count}, High: {high_count}, Medium: {medium_count}, Low: {low_count}

Top vulnerabilities:
{vuln_details}

Respond with three clearly labeled sections: RISK ASSESSMENT, IMPACT EXPLANATION, and REMEDIATION STEPS."""


class AIAnalysisResult:
    """Structured result from an AI analysis."""

    def __init__(
        self,
        risk_assessment: str,
        impact_explanation: str,
        remediation_steps: str,
        model: str,
        prompt_tokens: Optional[int] = None,
        completion_tokens: Optional[int] = None,
        raw_response: Optional[dict] = None,
    ):
        self.risk_assessment = risk_assessment
        self.impact_explanation = impact_explanation
        self.remediation_steps = remediation_steps
        self.model = model
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.raw_response = raw_response


class AIProvider(ABC):
    """Abstract base class for AI providers."""

    @abstractmethod
    def analyze_library(self, package_name: str, vulnerabilities: list[dict]) -> AIAnalysisResult:
        """Analyze vulnerabilities for a specific library.

        Args:
            package_name: Name of the package being analyzed.
            vulnerabilities: List of dicts with keys: vuln_id, severity, cvss_score, summary.
        """
        ...

    @abstractmethod
    def analyze_report(self, scan_data: dict) -> AIAnalysisResult:
        """Analyze an entire scan report.

        Args:
            scan_data: Dict with keys: total_packages, total_vulnerabilities,
                       critical_count, high_count, medium_count, low_count, top_vulns.
        """
        ...

    def _build_library_prompt(self, package_name: str, vulnerabilities: list[dict]) -> str:
        vuln_lines = []
        for v in vulnerabilities:
            vuln_lines.append(
                f"- {v.get('vuln_id', 'N/A')} | Severity: {v.get('severity', 'unknown')} "
                f"| CVSS: {v.get('cvss_score', 'N/A')} | {v.get('summary', 'No summary')}"
            )
        return LIBRARY_PROMPT_TEMPLATE.format(
            package_name=package_name,
            vuln_details="\n".join(vuln_lines),
        )

    def _build_report_prompt(self, scan_data: dict) -> str:
        vuln_lines = []
        for v in scan_data.get("top_vulns", []):
            vuln_lines.append(
                f"- {v.get('vuln_id', 'N/A')} in {v.get('package_name', 'unknown')} "
                f"| Severity: {v.get('severity', 'unknown')} | {v.get('summary', '')}"
            )
        return REPORT_PROMPT_TEMPLATE.format(
            total_packages=scan_data.get("total_packages", 0),
            total_vulnerabilities=scan_data.get("total_vulnerabilities", 0),
            critical_count=scan_data.get("critical_count", 0),
            high_count=scan_data.get("high_count", 0),
            medium_count=scan_data.get("medium_count", 0),
            low_count=scan_data.get("low_count", 0),
            vuln_details="\n".join(vuln_lines) if vuln_lines else "No detailed vulnerability data available.",
        )

    def _parse_sections(self, text: str) -> tuple[str, str, str]:
        """Parse the three sections from AI response text."""
        risk = ""
        impact = ""
        remediation = ""

        sections = {"RISK ASSESSMENT": "", "IMPACT EXPLANATION": "", "REMEDIATION STEPS": ""}
        current_section = None

        for line in text.split("\n"):
            upper = line.strip().upper().rstrip(":")
            if upper in sections:
                current_section = upper
                continue
            if current_section:
                sections[current_section] += line + "\n"

        risk = sections["RISK ASSESSMENT"].strip()
        impact = sections["IMPACT EXPLANATION"].strip()
        remediation = sections["REMEDIATION STEPS"].strip()

        # Fallback: if parsing failed, put everything in risk_assessment
        if not risk and not impact and not remediation:
            risk = text.strip()

        return risk, impact, remediation


class OpenAIProvider(AIProvider):
    """OpenAI GPT provider."""
    name = "openai"

    def __init__(self):
        import openai
        from web.models.settings import AppSetting

        api_key = AppSetting.get("openai_api_key") or current_app.config.get("OPENAI_API_KEY")
        if not api_key:
            raise ValueError("OPENAI_API_KEY not configured")
        self.client = openai.OpenAI(api_key=api_key)
        self.model = "gpt-4o-mini"

    def analyze_library(self, package_name: str, vulnerabilities: list[dict]) -> AIAnalysisResult:
        prompt = self._build_library_prompt(package_name, vulnerabilities)
        return self._call(prompt)

    def analyze_report(self, scan_data: dict) -> AIAnalysisResult:
        prompt = self._build_report_prompt(scan_data)
        return self._call(prompt)

    def _call(self, prompt: str) -> AIAnalysisResult:
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=1024,
            temperature=0.3,
        )
        content = response.choices[0].message.content or ""
        usage = response.usage
        risk, impact, remediation = self._parse_sections(content)

        return AIAnalysisResult(
            risk_assessment=risk,
            impact_explanation=impact,
            remediation_steps=remediation,
            model=self.model,
            prompt_tokens=usage.prompt_tokens if usage else None,
            completion_tokens=usage.completion_tokens if usage else None,
            raw_response={"content": content},
        )


class GeminiProvider(AIProvider):
    """Google Gemini provider."""
    name = "gemini"

    def __init__(self):
        import google.generativeai as genai
        from web.models.settings import AppSetting

        api_key = AppSetting.get("gemini_api_key") or current_app.config.get("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY not configured")
        genai.configure(api_key=api_key)
        self.model_name = "gemini-1.5-flash"
        self.model = genai.GenerativeModel(self.model_name)

    def analyze_library(self, package_name: str, vulnerabilities: list[dict]) -> AIAnalysisResult:
        prompt = self._build_library_prompt(package_name, vulnerabilities)
        return self._call(prompt)

    def analyze_report(self, scan_data: dict) -> AIAnalysisResult:
        prompt = self._build_report_prompt(scan_data)
        return self._call(prompt)

    def _call(self, prompt: str) -> AIAnalysisResult:
        response = self.model.generate_content(prompt)
        content = response.text or ""
        risk, impact, remediation = self._parse_sections(content)

        # Gemini doesn't always expose token counts in the same way
        usage_meta = getattr(response, "usage_metadata", None)
        prompt_tokens = getattr(usage_meta, "prompt_token_count", None)
        completion_tokens = getattr(usage_meta, "candidates_token_count", None)

        return AIAnalysisResult(
            risk_assessment=risk,
            impact_explanation=impact,
            remediation_steps=remediation,
            model=self.model_name,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            raw_response={"content": content},
        )


class ClaudeProvider(AIProvider):
    """Anthropic Claude provider."""
    name = "claude"

    def __init__(self):
        import anthropic
        from web.models.settings import AppSetting

        api_key = AppSetting.get("anthropic_api_key") or current_app.config.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY not configured")
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = "claude-sonnet-4-20250514"

    def analyze_library(self, package_name: str, vulnerabilities: list[dict]) -> AIAnalysisResult:
        prompt = self._build_library_prompt(package_name, vulnerabilities)
        return self._call(prompt)

    def analyze_report(self, scan_data: dict) -> AIAnalysisResult:
        prompt = self._build_report_prompt(scan_data)
        return self._call(prompt)

    def _call(self, prompt: str) -> AIAnalysisResult:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        content = response.content[0].text if response.content else ""
        risk, impact, remediation = self._parse_sections(content)

        return AIAnalysisResult(
            risk_assessment=risk,
            impact_explanation=impact,
            remediation_steps=remediation,
            model=self.model,
            prompt_tokens=response.usage.input_tokens if response.usage else None,
            completion_tokens=response.usage.output_tokens if response.usage else None,
            raw_response={"content": content},
        )


def get_ai_provider_name() -> Optional[str]:
    """Return the explicitly enabled provider; unreadable settings fail closed."""
    from cryptography.fernet import InvalidToken
    from web.models.settings import AppSetting

    try:
        provider_name = AppSetting.get("ai_provider", strict=True)
    except (InvalidToken, UnicodeError, ValueError):
        current_app.logger.exception("AI provider setting is unreadable; external AI is disabled.")
        return None
    if not provider_name:
        return None
    if provider_name not in ("openai", "gemini", "claude"):
        current_app.logger.error("Invalid AI provider setting; external AI is disabled.")
        return None
    return provider_name


def get_ai_provider() -> Optional[AIProvider]:
    """Get the explicitly configured AI provider, or None when disabled."""
    provider_name = get_ai_provider_name()
    if not provider_name:
        return None

    providers = {
        "openai": OpenAIProvider,
        "gemini": GeminiProvider,
        "claude": ClaudeProvider,
    }

    provider_class = providers.get(provider_name.lower())
    if not provider_class:
        return None

    try:
        return provider_class()
    except ValueError:
        return None
