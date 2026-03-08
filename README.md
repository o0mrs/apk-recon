# APK Recon - APK URL & Secrets Extractor

> **Disclaimer:** This tool is intended for **authorized security research, penetration testing, and educational purposes only.** Unauthorized use of this tool against applications you do not own or have explicit permission to analyze may violate applicable laws. The authors assume no liability for misuse.

## Overview

APK Recon is a command-line tool written in Go that decompiles Android APK files and extracts all URLs, API endpoints, secrets, tokens, and other security-relevant strings. It categorizes findings into 33 distinct categories and enriches URL findings with HTTP context metadata extracted from surrounding code.

## Features

- **Comprehensive extraction** across three scanning methods:
  - Decompiled source scanning (smali, XML, JSON, JS, and 26+ file types)
  - Raw APK ZIP binary scanning (classes.dex, resources.arsc, .so libraries)
  - DEX string extraction via the `strings` utility

- **33 categorized finding types** including:
  - HTTPS/HTTP URLs, WebSocket, FTP, Deep Links, Content URIs
  - API endpoints, GraphQL queries
  - AWS S3 buckets, Firebase URLs, cloud provider URLs, CDN URLs
  - API keys, AWS keys, secrets, passwords, private keys, JWTs, bearer tokens
  - Database connection strings, OAuth endpoints, redirect URIs
  - Email addresses, internal/public IP addresses

- **HTTP context extraction** for each URL finding:
  - HTTP method detection (GET, POST, PUT, DELETE, PATCH)
  - Content-Type inference (application/json, multipart/form-data, etc.)
  - Query parameter parsing from URL strings
  - Body/form parameter extraction from surrounding code
  - HTTP header detection from nearby code patterns
  - Surrounding code context (3 lines above and below)

- **Noise reduction** filters out XML namespaces, standard library references, and common boilerplate URLs

- **Concurrent scanning** using a worker pool sized to available CPU cores

- **Structured report** with per-category summary table and detailed findings in `output.txt`

## Prerequisites

- [Go](https://go.dev/dl/) 1.21 or later
- [apktool](https://apktool.org/) installed and available in PATH
- `strings` utility (pre-installed on macOS and most Linux distributions)

## Installation

```bash
git clone <repository-url>
cd extract_urls_from_apk
go build -o apk_recon .
```

## Usage

```bash
./apk_recon <path-to-apk>
```

### Example

```bash
./apk_recon target_app.apk
```

The tool will:

1. Decompile the APK using apktool
2. Scan all decompiled text files concurrently
3. Scan the raw APK as a ZIP for binary-embedded strings
4. Extract strings from DEX files
5. Write a categorized report to `output.txt`

### Output Format

Findings are grouped by category with metadata:

```
  [smali/com/app/network/ApiService.smali:142]
  https://api.example.com/v2/users
    |-- Method       : POST
    |-- Content-Type : application/json
    |-- Query Params : page=1, limit=20
    |-- Body Params  : email, password, username
    |-- Headers      : Authorization, X-Api-Key
    \-- Context:
       | const-string v1, "POST"
       | invoke-virtual {v0}, Lcom/app/Api;->postData()V
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0    | Success |
| 1    | Invalid arguments or file not found |
| 2    | apktool failure |
| 3    | Scan or output failure |

## Legal Notice

This tool is provided "as is" without warranty of any kind. It is designed to assist security researchers and developers in analyzing Android applications they are authorized to test. Users are solely responsible for ensuring compliance with all applicable laws and regulations. Do not use this tool against any application without proper authorization from the application owner.

## License

For authorized security research use only.
