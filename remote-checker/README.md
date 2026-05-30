# Remote HVCI & VBS Security Checker

A simple useless script to remotely query and verify Hypervisor-Protected Code Integrity (HVCI) and Virtualization-Based Security (VBS) status on Windows hosts via WMI/DCOM.

## Setup & Installation

This project uses `uv` for python virtual environment and dependency management.

1. **Create Virtual Environment:**

   ```bash
   uv venv
   source .venv/bin/activate
   ```

2. **Install Dependencies:**

   ```bash
   uv pip install -r requirements.txt
   ```

## Usage Guide

Run the script by targeting a remote machine. You can pass the credentials directly in the target string or via authentication arguments.

### Basic Syntax

```bash
python3 check-remote-hvci-vbs.py <target> [options]
```

Where `<target>` is formatted as `[[domain/]username[:password]@]<targetName or address>`.

### Authentication Examples

#### 1. Domain Authentication (Password Prompt)

If you omit the password, the tool will securely prompt you for it:

```bash
python3 check-remote-hvci-vbs.py CORP/Administrator@TARGET
```

#### 2. Direct Authentication (Password in Command)

```bash
python3 check-remote-hvci-vbs.py CORP/Administrator:P@ssw0rd!@TARGET
```

#### 3. Pass-the-Hash (NTLM Hash)

Useful for authenticating without a plaintext password:

```bash
python3 check-remote-hvci-vbs.py Administrator@TARGET -hashes LM:NT
```

#### 4. Kerberos Authentication

Grabs ticket-granting tickets automatically from your current session cache:

```bash
python3 check-remote-hvci-vbs.py Administrator@TARGET -k
```

---

## Output Formats & Configuration

### 1. Output Format Selection

By default, the script outputs formatted console text. You can retrieve results in `json` or `csv`:

```bash
# JSON Output
python3 check-remote-hvci-vbs.py Administrator@TARGET --format json

# CSV Output
python3 check-remote-hvci-vbs.py Administrator@TARGET --format csv
```

### 2. Save Results to File

Output can be written directly to a file:

```bash
python3 check-remote-hvci-vbs.py Administrator@TARGET -o results.json
```

### 3. Specify RPC Authentication Level

```bash
python3 check-remote-hvci-vbs.py Administrator@TARGET -rpc-auth-level privacy
```

### 4. Diagnostics (Verbose Output)

Use `-v` or `--verbose` to view underlying WMI and DCOM namespace traversal details:

```bash
python3 check-remote-hvci-vbs.py Administrator@TARGET -v
```
