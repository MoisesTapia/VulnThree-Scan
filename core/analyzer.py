from openai import OpenAI
from openai import OpenAIError, APIError, RateLimitError
import time
import os
import json


def analyze_with_gpt(results, token):
    # Validar y sanitizar el token antes de usarlo
    if not token or not isinstance(token, str):
        print("❌ Invalid API token provided.")
        return
    
    # Enmascarar el token para evitar exposición en logs
    masked_token = token[:6] + "*" * (len(token) - 8) + token[-2:] if len(token) > 8 else "*" * len(token)
    print(f"🔐 Using API token: {masked_token}")
    
    client = OpenAI(api_key=token)

    for lib, data in results.items():
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            print(f"✅ {lib} has no known vulnerabilities.")
            continue

        print(f"\n🤖 Analyzing {len(vulns)} vulnerabilities for `{lib}` with ChatGPT...\n")

        for vuln in vulns:
            cve = ", ".join([a for a in vuln.get("aliases", []) if a.startswith("CVE-")]) or vuln.get("id")
            prompt = f"""
You are a cybersecurity expert specialized in software supply chain security.

Analyze the following vulnerability:

Library: {lib}
CVE: {cve}
Severity: {vuln.get('severity')}
Summary: {vuln.get('summary') or "N/A"}
Details: {vuln.get('details')}

Respond with:
1. A short explanation of how this vulnerability impacts an application.
2. The potential risks for developers and users.
3. Suggested remediations.
"""

            try:
                response = client.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.7
                )
                print(f"🛡️ Analysis for {cve} in {lib}:\n{response.choices[0].message.content}\n")
                time.sleep(2)

            except RateLimitError:
                print("⚠️ Rate limit reached. Try again later or upgrade your plan.")
                return
            except APIError as e:
                if "insufficient_quota" in str(e):
                    print("⚠️ Your OpenAI quota is exceeded or inactive. Check: https://platform.openai.com/account/usage")
                    return
                else:
                    # No exponer detalles del error que puedan contener el token
                    print(f"❌ API error analyzing {cve}: An error occurred with the OpenAI API.")
            except OpenAIError as e:
                # No exponer detalles del error que puedan contener el token
                print(f"❌ Unexpected error with OpenAI while analyzing {cve}: An unexpected error occurred.")


def analyze_report_with_gpt(file_path, token):
    if not os.path.exists(file_path):
        print(f"❌ Report file not found: {file_path}")
        return

    if not file_path.endswith(".json"):
        print("⚠️ Only JSON-based reports are supported for analysis.")
        return

    with open(file_path) as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError:
            print("❌ Invalid JSON format in report.")
            return

    # Validar y sanitizar el token antes de usarlo
    if not token or not isinstance(token, str):
        print("❌ Invalid API token provided.")
        return
    
    # Enmascarar el token para evitar exposición en logs
    masked_token = token[:6] + "*" * (len(token) - 8) + token[-2:] if len(token) > 8 else "*" * len(token)
    print(f"🔐 Using API token: {masked_token}")
    
    client = OpenAI(api_key=token)

    prompt = f"""
You are a cybersecurity expert in software supply chain security.

This report contains vulnerability information for multiple open-source Python libraries. Analyze the report and provide:

1. A high-level summary of the affected libraries.
2. The most critical CVEs and their potential impact.
3. Suggestions for developers and security engineers to reduce risk.
4. Any red flags or unusual patterns you identify.
5. Recommended next steps in terms of patching or mitigation.

Raw JSON input:
{json.dumps(data, indent=2)[:6000]}  # Limit token usage; truncate if necessary
"""

    try:
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.7
        )
        print("🧠 Report analysis:\n")
        print(response.choices[0].message.content)
    except Exception as e:
        # No exponer detalles del error que puedan contener el token
        print("❌ Error analyzing report: An error occurred while analyzing the report.")
