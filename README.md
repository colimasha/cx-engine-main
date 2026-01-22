# CX-Engine: Enterprise Security Scanning Platform *project abandoned for a while

A hybrid open-source security scanning engine combining **Rust** for high-performance operations and **Python** for advanced analysis. CX-Engine is designed for enterprise security auditing with a modular, multi-engine architecture.

---

## 📋 Overview

CX-Engine is a unified command-line security tool that orchestrates multiple scanning engines for comprehensive security assessments. It covers three critical security domains:

- **Active Directory (AD) Scanning**: LDAP/AD reconnaissance and vulnerability detection
- **Web Vulnerability Scanning**: Advanced web crawler with vulnerability detection
- **Malware Analysis**: Static code analysis and YARA-based malware detection (planned)

---

## 🏗️ Architecture

### Project Structure

```
cx-checker-main/
├── cx-engine.py                 # Main CLI entry point
├── cx-engine/
│   └── python/
│       ├── cx_engine/           # Python engine package
│       └── pyproject.toml        # Python project config
├── engines/
│   ├── ad/                      # AD/LDAP scanner (Rust)
│   │   ├── Cargo.toml
│   │   └── src/main.rs
│   └── web/                     # Web vulnerability scanner (Python)
│       └── scanner.py
├── pyproject.toml               # Root Python dependencies
├── Cargo.toml                   # Rust workspace root
└── README.md                    # This file
```

### Engine Details

#### AD Engine (`engines/ad/`)
- **Language**: Rust
- **Purpose**: High-performance Active Directory and LDAP scanning
- **Capabilities**: User enumeration, group discovery, permission analysis
- **Performance**: Optimized for large enterprise environments

#### Web Engine (`engines/web/`)
- **Language**: Python
- **Purpose**: Advanced web vulnerability crawling and detection
- **Features**: Spider crawling, vulnerability pattern matching, request analysis
- **Target**: Web applications and services

#### Malware Engine (Planned)
- **Language**: Rust
- **Purpose**: Static analysis and malware detection
- **Integration**: YARA rule engine support

---

## 📦 Prerequisites

### System Requirements
- **Python**: 3.10 or later
- **Rust**: Latest stable version (via rustup)
- **Cargo**: Comes with Rust installation

### Optional
- Virtualenv or conda for Python isolation (recommended)

---

## 🚀 Installation & Setup

### 1. Clone the Repository
```bash
git clone <repository-url>
cd cx-checker-main
```

### 2. Install Python Dependencies
```bash
pip install -r requirements.txt
# or using uv (faster):
uv pip install -r requirements.txt
```

### 3. Build Rust Engines
```bash
cd engines/ad
cargo build --release
cd ../../
```

---

## 💻 Usage

### Basic Command Structure
```bash
python3 cx-engine.py <engine> --target <target>
```

### Examples

**AD/LDAP Scanning**:
```bash
python3 cx-engine.py ad --target demo.local
python3 cx-engine.py ad --target 192.168.1.10
```

**Web Vulnerability Scanning**:
```bash
python3 cx-engine.py web --target https://example.com
python3 cx-engine.py web --target https://api.internal.local
```

**Malware Analysis** (Coming Soon):
```bash
python3 cx-engine.py malware --target /path/to/binary
```

### CLI Options
- `--target` (required): Target to scan (domain, IP, or URL)
- `--output` (optional): Output format (json, csv, html)
- `--verbose` (optional): Enable verbose logging

---

## 🔧 Development

### Project Dependencies

**Python**:
```
fastapi>=0.128.0          # Modern async web framework
uvicorn>=0.40.0           # ASGI server
```

**Rust**: See individual engine `Cargo.toml` files

### Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Make changes to the relevant engine
4. Test thoroughly: `cargo test` (Rust) / `pytest` (Python)
5. Submit a pull request

---

## 📊 Output & Reporting

Scan results are provided in multiple formats:

- **JSON**: Structured data for integration and scripting
- **CSV**: Spreadsheet-compatible format for reporting
- **HTML**: Interactive reports for stakeholders (planned)
- **Console**: Real-time output with progress indicators

---

## 🛡️ Security Considerations

- All scans are non-destructive and read-only
- Credentials are handled securely via environment variables or encrypted config files
- Rust components provide memory safety against buffer overflows
- Regular updates recommended to maintain detection accuracy

---

## 🐛 Troubleshooting

### Issue: "cargo not found"
**Solution**: Install Rust via [https://rustup.rs/](https://rustup.rs/)

### Issue: "ModuleNotFoundError: No module named..."
**Solution**: Ensure Python dependencies are installed:
```bash
pip install -r requirements.txt
```

### Issue: "Permission denied" on AD scans
**Solution**: Ensure account has appropriate LDAP query permissions on the target domain

---

## 📝 License

This project is open-source. See LICENSE file for details.

---

## 📧 Support & Feedback

For issues, feature requests, or questions:
1. Check existing GitHub issues
2. Create a new issue with detailed description
3. Include scan logs and target information (sanitized)
