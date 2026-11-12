# Example 1: `yt-dlp` Bug Triage, Introspection, and Companion Staging

This document demonstrates an end-to-end bug routing session using `bugrouter` on a real-world crash observed in `yt-dlp` while attempting to extract a Yandex video preview URL (`https://yandex.com/video/preview/5917366368908991476`).

It walks through all key stages of the toolchain:
1. **Verification (`bugrouter verify`)**: Running reproduction in a clean subshell and capturing duration, exit status, redacted output, and a cryptographic proof digest.
2. **Triage (`bugrouter triage`)**: Scrubbing environment secrets, parsing stack traces, resolving candidates, and determining canonical upstream tracker targets.
3. **Introspection (`bugrouter introspect`)**: Querying GitHub YAML issue forms and enforcing upstream maintainer policies (`NO AI / NO LLM POLICY`).
4. **Deduplication (`bugrouter dedup`)**: Scoring upstream GitHub issues to detect duplicate tickets.
5. **Drafting (`bugrouter draft`)**: Staging the ticket locally and enforcing Companion Mode (`companion_only`) to block automated bot submissions and produce a prefilled browser URL for human review.
6. **Resolution Pipeline (`bugrouter resolve`)**: Testing canonical resolution across workspace, OS packages (`dpkg`), and web domain layers.
7. **MCP Server (`bugrouter mcp`)**: Direct JSON-RPC execution over stdio for system telemetry and secret scrubbing.

---

### 1. `bugrouter verify` (Execution & Proof Digest)

Verifies and reproduces the failure in a clean subshell, capturing duration, exit status, redacted output, and a cryptographic proof digest.

```bash
./bin/bugrouter verify -- yt-dlp --simulate "https://yandex.com/video/preview/5917366368908991476"
```

```json
{
  "command": "yt-dlp --simulate https://yandex.com/video/preview/5917366368908991476",
  "reproduced": true,
  "exit_code": 1,
  "duration_ms": 1169,
  "scrubbed_output": "[YandexVideoPreview] Extracting URL: https://yandex.com/video/preview/5917366368908991476\n[YandexVideoPreview] 5917366368908991476: Downloading webpage\nERROR: [YandexVideoPreview] 5917366368908991476: Unable to extract data_raw; please report this issue on  https://github.com/yt-dlp/yt-dlp/issues?q= , filling out the appropriate issue template. Confirm you are on the latest version using  yt-dlp -U\n",
  "candidates": [
    {
      "query": "github.com/yt-dlp/yt-dlp",
      "source": "repo_url",
      "evidence": "ERROR: [YandexVideoPreview] 5917366368908991476: Unable to extract data_raw; please report this issue on  https://github.com/yt-dlp/yt-dlp/issues?q= , filling out the appropriate issue template. Con..."
    }
  ],
  "proof_digest": "c044f55eef3c348af6eb098111ddd4b41b29fb1116fd45c04dcdb6279d72be57",
  "verified_at": "2026-11-12T16:50:47.339681611Z"
}
```

---

### 2. `bugrouter triage` (Log Attribution & Target Resolution)

Parses the raw crash log, strips environment/secrets, resolves tracker candidates, and determines the upstream tracker.

```bash
./bin/bugrouter triage --no-cache --log-file /tmp/yt_err_v.txt
```

```json
{
  "candidates": [
    {
      "query": "github.com/yt-dlp/yt-dlp",
      "source": "repo_url",
      "evidence": "ERROR: [YandexVideoPreview] 5917366368908991476: Unable to extract data_raw; please report this issue on  https://github.com/yt-dlp/yt-dlp/issues?q= , filling out the appropriate issue template. Con..."
    }
  ],
  "resolved_target": {
    "query": "github.com/yt-dlp/yt-dlp",
    "canonical_name": "yt-dlp",
    "layer": "web-domain",
    "repository_url": "https://github.com/yt-dlp/yt-dlp",
    "tracker": {
      "protocol": "github",
      "url": "https://github.com/yt-dlp/yt-dlp/issues"
    }
  },
  "scrubbed_log": "[debug] Command-line config: ['-v', '--simulate', 'https://yandex.com/video/preview/5917366368908991476']\n[debug] System config \"/etc/yt-dlp.conf\": []\n[debug] Encodings: locale UTF-8, fs utf-8, pref UTF-8, out utf-8 (No ANSI), error utf-8 (No ANSI), screen utf-8 (No ANSI)\n[debug] yt-dlp version stable@2026.08.19 from yt-dlp/yt-dlp [594bd50c2] (zip)\n[debug] Python 3.14.4 (CPython x86_64 64bit) - Linux-6.18.33.2-microsoft-standard-WSL2-x86_64-with-glibc2.43 (OpenSSL 3.5.5 27 Jan 2026, glibc 2.43)\n[debug] exe versions: ffmpeg 8.0.1 (setts), ffprobe 8.0.1\n[debug] Optional libraries: Cryptodome-3.20.0, brotli-1.2.0, certifi-2026.01.04, mutagen-1.47.0, requests-2.32.5, sqlite3-3.46.1, urllib3-2.6.3, websockets-15.0.1, yt_dlp_ejs-0.8.0\n[debug] JS runtimes: none\n[debug] Proxy map: {}\n[debug] Request Handlers: urllib, requests, websockets\n[debug] Plugin directories: none\n[debug] Loaded 1744 extractors\n[YandexVideoPreview] Extracting URL: https://yandex.com/video/preview/5917366368908991476\n[YandexVideoPreview] 5917366368908991476: Downloading webpage\nERROR: [YandexVideoPreview] 5917366368908991476: Unable to extract data_raw; please report this issue on  https://github.com/yt-dlp/yt-dlp/issues?q= , filling out the appropriate issue template. Confirm you are on the latest version using  yt-dlp -U\n  File \"/usr/local/bin/yt-dlp/yt_dlp/extractor/common.py\", line 765, in extract\n    ie_result = self._real_extract(url)\n  File \"/usr/local/bin/yt-dlp/yt_dlp/extractor/yandexvideo.py\", line 186, in _real_extract\n    data_raw = self._search_regex(r'window.Ya.__inline_params__\\s*=\\s*JSON.parse\\(\\x27([^\"]+?\\u0022video\\u0022:[^\"]+?})\\x27\\);', webpage, 'data_raw')\n  File \"/usr/local/bin/yt-dlp/yt_dlp/extractor/common.py\", line 1342, in _search_regex\n    raise RegexNotFoundError(f'Unable to extract {_name}')\n\n",
  "next_actions": [
    "Run 'bugrouter draft --title <title> --steps <steps> yt-dlp' to stage a verified bug ticket"
  ]
}
```

---

### 3. `bugrouter introspect` (Issue Template & AI Opt-Out Detection)

Queries the upstream issue templates, extracts form fields/validations, and checks maintainer policy rules (triggering `ai_opt_out: true`).

```bash
export GH_TOKEN=$(gh auth token)
./bin/bugrouter introspect --no-cache --json yt-dlp
```

```json
{
  "name": "Core bug report",
  "file_name": "4_bug_report.yml",
  "description": "Report a bug unrelated to any particular site or extractor",
  "format": "github-form",
  "protocol": "github",
  "labels": [
    "triage",
    "bug"
  ],
  "fields": [
    {
      "id": "checklist",
      "label": "Checklist",
      "description": "Carefully read and work through this check list in order to prevent the most common mistakes and misuse of yt-dlp:",
      "type": "checkboxes",
      "required": false,
      "options": [
        "I've read the [**NO AI / NO LLM POLICY**](https://github.com/yt-dlp/yt-dlp/blob/master/CONTRIBUTING.md#no-ai--no-llm-policy) and understand I may be blocked from the repository if it is violated",
        "I'm reporting a bug unrelated to a specific site",
        "I've verified that I have **updated yt-dlp to nightly or master** ([update instructions](https://github.com/yt-dlp/yt-dlp#update-channels))",
        "I've searched [known issues](https://github.com/yt-dlp/yt-dlp/issues/3766), [the FAQ](https://github.com/yt-dlp/yt-dlp/wiki/FAQ), and the [bugtracker](https://github.com/yt-dlp/yt-dlp/issues?q=is%3Aissue%20-label%3Aspam%20%20) for similar issues **including closed ones**. DO NOT post duplicates"
      ]
    },
    {
      "id": "description",
      "label": "Provide a description that is worded well enough to be understood",
      "description": "See [is-the-description-of-the-issue-itself-sufficient](https://github.com/yt-dlp/yt-dlp/blob/master/CONTRIBUTING.md#is-the-description-of-the-issue-itself-sufficient)",
      "type": "textarea",
      "required": true
    },
    {
      "id": "verbose",
      "label": "Provide verbose output that clearly demonstrates the problem",
      "description": "This is mandatory unless absolutely impossible to provide. If you are unable to provide the output, please explain why.",
      "type": "checkboxes",
      "required": false,
      "options": [
        "Run **your** yt-dlp command with **-vU** flag added (`yt-dlp -vU <your command line>`)",
        "If using API, add `'verbose': True` to `YoutubeDL` params instead",
        "Copy the WHOLE output (starting with `[debug] Command-line config`) and insert it below"
      ]
    },
    {
      "id": "log",
      "label": "Complete Verbose Output",
      "description": "It should start like this:",
      "type": "textarea",
      "required": true
    }
  ],
  "policy": {
    "ai_opt_out": true,
    "opt_out_reason": "- label: I've read the [**NO AI / NO LLM POLICY**](https://github.com/yt-dlp/yt-dlp/blob/master/CONTRIBUTING.md#no-ai--no-llm-policy) and understand I may be blocked from the repository if it is violated"
  }
}
```

---

### 4. `bugrouter dedup` (Fuzzy Duplicate Detection)

Searches upstream GitHub issues and scores potential duplicate reports.

```bash
./bin/bugrouter dedup yt-dlp "ERROR: [YandexVideoPreview] : Unable to extract data_raw."
```

```text
[#15912] (100%) open - ERROR: [YandexVideoPreview] : Unable to extract data_raw. (https://github.com/yt-dlp/yt-dlp/issues/15912)
[#16047] (83%) closed - ERROR: [YandexVideoPreview] 14047454592352574088: Unable to extract data_raw (https://github.com/yt-dlp/yt-dlp/issues/16047)
[#15962] (33%) closed - [yandex.kz] Video cannot extract data_raw for the video preview (https://github.com/yt-dlp/yt-dlp/issues/15962)
```

---

### 5. `bugrouter draft` (Staged Issue Staging & Policy Guard)

Generates the complete draft ticket matching the repository's template, enforces `companion_only` (blocking automated bot submission due to upstream maintainer AI policy), and formats a deep link prefilled for human review.

```bash
export GH_TOKEN=$(gh auth token)
./bin/bugrouter draft --no-cache \
  --title "[YandexVideoPreview] Unable to extract data_raw due to SmartCaptcha redirect" \
  --summary "yt-dlp fails to extract YandexVideoPreview URLs because Yandex redirects requests to /showcaptcha (SmartCaptcha), and YandexVideoPreviewIE does not detect the captcha response before searching for window.Ya.__inline_params__." \
  --steps "1. Run yt-dlp -v --simulate https://yandex.com/video/preview/5917366368908991476\n2. Observe Unable to extract data_raw error" \
  --logs "$(cat /tmp/yt_err_v.txt)" \
  --with-telemetry \
  yt-dlp
```

```text
Draft ID:       85362b1a9858c7d4
Status:         companion_only
Staged Path:    /home/ricci/.local/share/bugrouter/drafts/85362b1a9858c7d4.json
Target:         yt-dlp
Title:          [YandexVideoPreview] Unable to extract data_raw due to SmartCaptcha redirect
Quality:        100/100 (ready, passed=true)
Companion Only: automated submission blocked (- label: I've read the [**NO AI / NO LLM POLICY**](https://github.com/yt-dlp/yt-dlp/blob/master/CONTRIBUTING.md#no-ai--no-llm-policy) and understand I may be blocked from the repository if it is violated)
Submission URL: https://github.com/yt-dlp/yt-dlp/issues/new?title=%5BYandexVideoPreview%5D+Unable+to+extract+data_raw+due+to+SmartCaptcha+redirect&body=%23%23%23+Checklist%0A%0A_No+response_%0A%0A%23%23%23+Provide+a+description+that+is+worded+well+enough+to+be+understood%0A%0Ayt-dlp+fails+to+extract+YandexVideoPreview+URLs+because+Yandex+redirects+requests+to+%2Fshowcaptcha+%28SmartCaptcha%29%2C+and+YandexVideoPreviewIE+does+not+detect+the+captcha+response+before+searching+for+window.Ya.__inline_params__.%0A%0A%23%23%23+Provide+verbose+output+that+clearly+demonstrates+the+problem%0A%0A_No+response_%0A%0A%23%23%23+Complete+Verbose+Output%0A%0A%5Bdebug%5D+Command-line+config%3A+%5B%27-v%27%2C+%27--simulate%27%2C+%27https%3A%2F%2Fyandex.com%2Fvideo%2Fpreview%2F5917366368908991476%27%5D%0A%5Bdebug%5D+System+config+%22%2Fetc%2Fyt-dlp.conf%22%3A+%5B%5D%0A%5Bdebug%5D+Encodings%3A+locale+UTF-8%2C+fs+utf-8%2C+pref+UTF-8%2C+out+utf-8+%28No+ANSI%29%2C+error+utf-8+%28No+ANSI%29%2C+screen+utf-8+%28No+ANSI%29%0A%5Bdebug%5D+yt-dlp+version+stable%402026.08.19+from+yt-dlp%2Fyt-dlp+%5B594bd50c2%5D+%28zip%29%0A%5Bdebug%5D+Python+3.14.4+%28CPython+x86_64+64bit%29+-+Linux-6.18.33.2-microsoft-standard-WSL2-x86_64-with-glibc2.43+%28OpenSSL+3.5.5+27+Jan+2026%2C+glibc+2.43%29%0A%5Bdebug%5D+exe+versions%3A+ffmpeg+8.0.1+%28setts%29%2C+ffprobe+8.0.1%0A%5Bdebug%5D+Optional+libraries%3A+Cryptodome-3.20.0%2C+brotli-1.2.0%2C+certifi-2026.01.04%2C+mutagen-1.47.0%2C+requests-2.32.5%2C+sqlite3-3.46.1%2C+urllib3-2.6.3%2C+websockets-15.0.1%2C+yt_dlp_ejs-0.8.0%0A%5Bdebug%5D+JS+runtimes%3A+none%0A%5Bdebug%5D+Proxy+map%3A+%7B%7D%0A%5Bdebug%5D+Request+Handlers%3A+urllib%2C+requests%2C+websockets%0A%5Bdebug%5D+Plugin+directories%3A+none%0A%5Bdebug%5D+Loaded+1744+extractors%0A%5BYandexVideoPreview%5D+Extracting+URL%3A+https%3A%2F%2Fyandex.com%2Fvideo%2Fpreview%2F5917366368908991476%0A%5BYandexVideoPreview%5D+5917366368908991476%3A+Downloading+webpage%0AERROR%3A+%5BYandexVideoPreview%5D+5917366368908991476%3A+Unable+to+extract+data_raw%3B+please+report+this+issue+on++https%3A%2F%2Fgithub.com%2Fyt-dlp%2Fyt-dlp%2Fissues%3Fq%3D+%2C+filling+out+the+appropriate+issue+template.+Confirm+you+are+on+the+latest+version+using++yt-dlp+-U%0A++File+%22%2Fusr%2Flocal%2Fbin%2Fyt-dlp%2Fyt_dlp%2Fextractor%2Fcommon.py%22%2C+line+765%2C+in+extract%0A++++ie_result+%3D+self._real_extract%28url%29%0A++File+%22%2Fusr%2Flocal%2Fbin%2Fyt-dlp%2Fyt_dlp%2Fextractor%2Fyandexvideo.py%22%2C+line+186%2C+in+_real_extract%0A++++data_raw+%3D+self._search_regex%28r%27window.Ya.__inline_params__%5Cs%2A%3D%5Cs%2AJSON.parse%5C%28%5C%27%28%5B%5E%22%5D%2B%3F%5C%5Cu0022video%5C%5Cu0022%3A%5B%5E%22%5D%2B%3F%7D%29%5C%27%5C%29%3B%27%2C+webpage%2C+%27data_raw%27%29%0A++File+%22%2Fusr%2Flocal%2Fbin%2Fyt-dlp%2Fyt_dlp%2Fextractor%2Fcommon.py%22%2C+line+1342%2C+in+_search_regex%0A++++raise+RegexNotFoundError%28f%27Unable+to+extract+%7B_name%7D%27%29

Potential Upstream Duplicates (3 found):
  - [open] (100% match) ERROR: [YandexVideoPreview] : Unable to extract data_raw.
    https://github.com/yt-dlp/yt-dlp/issues/15912
  - [closed] (83% match) ERROR: [YandexVideoPreview] 14047454592352574088: Unable to extract data_raw
    https://github.com/yt-dlp/yt-dlp/issues/16047
  - [closed] (33% match) [yandex.kz] Video cannot extract data_raw for the video preview
    https://github.com/yt-dlp/yt-dlp/issues/15962
```

---

### 6. `bugrouter resolve` (Resolution Pipeline Test)

Tests resolving canonical upstream trackers across repository, system packages, and web domains.

```bash
./bin/bugrouter resolve bugrouter && echo '---' && \
./bin/bugrouter resolve curl && echo '---' && \
./bin/bugrouter resolve ffmpeg && echo '---' && \
./bin/bugrouter resolve yt-dlp
```

```text
Canonical Name: bugrouter
Local Version:  2026.11.0
Layer:          workspace
Protocol:       github
Tracker URL:    https://github.com/riccivr/bugrouter/issues
---
Canonical Name: curl
Local Version:  8.18.0-1ubuntu2.8
Layer:          os-pkg
Protocol:       web-url
Tracker URL:    https://curl.se
---
Canonical Name: ffmpeg
Local Version:  7:8.0.1-3ubuntu2
Layer:          os-pkg
Protocol:       web-url
Tracker URL:    https://ffmpeg.org
---
Canonical Name: yt-dlp
Layer:          web-domain
Protocol:       github
Tracker URL:    https://github.com/yt-dlp/yt-dlp/issues
```

---

### 7. `bugrouter mcp` (JSON-RPC Protocol Server)

Direct test of the Model Context Protocol stdio server responding to client calls (`get_telemetry` and `scrub_text`).

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_telemetry","arguments":{}}}\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scrub_text","arguments":{"text":"postgres://admin:secret123@db.internal:5432/prod /home/ricci/.ssh/id_rsa"}}}\n' | ./bin/bugrouter mcp
```

```json
{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"prompts":{},"resources":{"listChanged":true},"tools":{}},"protocolVersion":"2024-11-05","serverInfo":{"name":"bugrouter","version":"2026.11.0"}}}
{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\n  \"os\": \"linux\",\n  \"arch\": \"amd64\",\n  \"kernel_version\": \"6.18.33.2-microsoft-standard-WSL2\",\n  \"cpu_model\": \"AMD Ryzen 7 7700X 8-Core Processor\",\n  \"num_cpu\": 16,\n  \"gpus\": [\n    \"PCI c0c0:00:00.0 (dxgkrnl)\",\n    \"PCI fd60:00:00.0 (dxgkrnl)\"\n  ],\n  \"gpu_models\": [\n    \"PCI c0c0:00:00.0 (dxgkrnl)\",\n    \"PCI fd60:00:00.0 (dxgkrnl)\"\n  ],\n  \"display_server\": \"wayland\",\n  \"driver_version\": \"617.14\"\n}"}],"isError":false}}
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"postgres://admin:[REDACTED_PASSWORD]@db.internal:5432/prod ~/key"}],"isError":false}}
```
