import textwrap

readme_content = textwrap.dedent("""
    # 🔍 vulnthree

    `vulnthree` is a CLI tool written in Python to scan security vulnerabilities in Python libraries and their dependencies using the OSV.dev vulnerability database. It supports multiple report formats including JSON, SPDX, CycloneDX and SWID.

    ## 🚀 Installation

    Clone the repository and make sure you are using Python 3.8+:

    ```bash
    git clone https://github.com/youruser/vulnthree.git
    cd vulnthree
    pip install -r requirements.txt
    ```

    ## 🧪 Available Commands

    ### Scan one or multiple libraries
    ```bash
    python3 vulnthree.py -sl flask==2.0
    ```

    ### Scan from a requirements.txt file
    ```bash
    python3 vulnthree.py -sr requirements.txt
    ```

    ### Show declared dependencies (unresolved)
    ```bash
    python3 vulnthree.py -dt flask==2.0 urllib3==1.23
    ```

    ### Resolve and print full dependency tree (via pip)
    ```bash
    python3 vulnthree.py -rt flask==2.0 urllib3==1.23
    ```

    ### Resolve tree and automatically scan for vulnerabilities
    ```bash
    python3 vulnthree.py -rt flask==2.0 urllib3==1.23 --scan-after-resolve
    ```

    ## 📄 Report Formats

    You can generate reports with the following flags:

    | Flag       | Description                                |
    |------------|--------------------------------------------|
    | `-o`       | JSON output (`reports/output.json`)        |
    | `-spdx`    | SPDX format (`reports/output.spdx.json`)   |
    | `-cdx`     | CycloneDX format (`reports/output.cdx.json`) |
    | `-swid`    | SWID format (`reports/output.swid.json`)   |
    | `-oa`      | All the above formats                      |

    Example with SPDX output:
    ```bash
    python3 vulnthree.py -rt flask==2.0 --scan-after-resolve -o -spdx
    ```

    ## 🤖 ChatGPT Integration

    You can use ChatGPT to analyze the vulnerabilities found in your libraries or reports.

    ### Analyze vulnerabilities for specific libraries

    ```bash
    python3 vulnthree.py -sl flask==2.0 django==3.0 --check-gpt --gpt-token <YOUR_API_KEY>
    ```

    This will:

    - Scan the given libraries for known vulnerabilities
    - Use ChatGPT to analyze each CVE
    - Provide:
      1. How the vulnerability affects the application
      2. Potential risks to developers and users
      3. Suggested remediations

    ### Analyze reports using ChatGPT

    You can also analyze any generated report (`.json`, `.cdx.json`, `.spdx.json`, `.swid.json`):

    ```bash
    python3 vulnthree.py --check-gpt --gpt-token <YOUR_API_KEY> reports/output.spdx.json
    ```

    ### Use a `.env` file for your token

    Instead of passing the token each time, create a `.env` file with:

    ```
    OPENAI_API_KEY=your_openai_token
    ```

    ### ⚠️ Common errors

    - **Quota exceeded**:
      ```
      ⚠️ Your OpenAI quota is exceeded or inactive. Check: https://platform.openai.com/account/usage
      ```

    - **Rate limit exceeded**:
      ```
      ⚠️ Rate limit reached. Try again later or upgrade your plan.
      ```

    > Visit [platform.openai.com/account/usage](https://platform.openai.com/account/usage) to check your API usage or billing limits.

    ## 👨‍💻 Author

    Created by `cl0wnr3v` 🐍✨

    ---
    Contributions and PRs are welcome!
""")

with open("README.md", "w") as f:
    f.write(readme_content)

print("✅ README.md updated with ChatGPT integration section.")