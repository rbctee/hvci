#!/usr/bin/env python3
"""
HVCI Vulnerable Driver Blocklist Downloader & Parser

This script retrieves the Hypervisor-Protected Code Integrity (HVCI) / Windows Defender
Application Control (WDAC) Vulnerable Driver Blocklist from Microsoft, parses the XML,
and lists all blacklisted drivers, file hashes, and blocked signers.

Url: https://aka.ms/VulnerableDriverBlockList
"""

import argparse
import csv
import io
import json
import os
import re
import sys
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
import unicodedata

# Color Palette for Premium CLI output
COLOR_HEADER = "\033[95m"
COLOR_BLUE = "\033[94m"
COLOR_CYAN = "\033[96m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_RED = "\033[91m"
COLOR_RESET = "\033[0m"
COLOR_BOLD = "\033[1m"
COLOR_UNDERLINE = "\033[4m"

DEFAULT_BLOCKLIST_URL = "https://aka.ms/VulnerableDriverBlockList"
XML_NAMESPACE = "urn:schemas-microsoft-com:sipolicy"


def get_visual_width(s):
    """Computes the visual column width of a string taking East Asian characters into account."""
    width = 0
    for char in s:
        if unicodedata.east_asian_width(char) in ('W', 'F', 'A'):
            width += 2
        else:
            width += 1
    return width


def pad_string(s, target_width, align='left'):
    """Pads or truncates a string based on its visual width instead of character count."""
    if not isinstance(s, str):
        s = str(s)
    current_width = get_visual_width(s)
    if current_width == target_width:
        return s
    elif current_width > target_width:
        truncated = ""
        width_acc = 0
        limit = target_width - 2
        for char in s:
            char_w = 2 if unicodedata.east_asian_width(char) in ('W', 'F', 'A') else 1
            if width_acc + char_w > limit:
                break
            truncated += char
            width_acc += char_w
        truncated += ".."
        width_acc += 2
        return truncated + " " * (target_width - width_acc)
    else:
        padding = " " * (target_width - current_width)
        if align == 'right':
            return padding + s
        return s + padding


def get_colored_text(text, color, use_color=True):
    """Wraps text in ANSI escape sequence if colors are enabled."""
    if use_color:
        return f"{color}{text}{COLOR_RESET}"
    return text


def download_blocklist(url, use_color=True):
    """Downloads the Vulnerable Driver Blocklist ZIP archive in memory."""
    print(get_colored_text(f"[*] Fetching blocklist from: {url}", COLOR_CYAN, use_color), file=sys.stderr)
    
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            content_len = response.getheader('Content-Length')
            total_size = int(content_len) if content_len else 0
            
            # Simple progress bar or download message
            if total_size > 0:
                print(get_colored_text(f"[*] Downloading {total_size / 1024:.1f} KB...", COLOR_CYAN, use_color), file=sys.stderr)
            
            data = response.read()
            print(get_colored_text("[+] Download completed successfully!", COLOR_GREEN, use_color), file=sys.stderr)
            return io.BytesIO(data)
    except Exception as e:
        print(get_colored_text(f"[!] Error downloading blocklist: {e}", COLOR_RED, use_color), file=sys.stderr)
        sys.exit(1)


def parse_xml_policy(xml_content, use_color=True):
    """Parses the policy XML to extract blocklist data."""
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        print(get_colored_text(f"[!] XML Parse Error: {e}", COLOR_RED, use_color), file=sys.stderr)
        sys.exit(1)

    # Namespaces dict
    ns = {"ns": XML_NAMESPACE}
    
    # Get Policy Version
    version_el = root.find("ns:VersionEx", ns)
    version = version_el.text.strip() if version_el is not None else "Unknown"

    # 1. Parse File Attributes (definitions of files with versions, etc.)
    file_attribs = {}
    for fa in root.findall(".//ns:FileAttrib", ns):
        fa_id = fa.get("ID")
        if fa_id:
            file_attribs[fa_id] = {
                "id": fa_id,
                "friendly_name": fa.get("FriendlyName", ""),
                "file_name": fa.get("FileName", ""),
                "internal_name": fa.get("InternalName", ""),
                "min_version": fa.get("MinimumFileVersion", "0.0.0.0"),
                "max_version": fa.get("MaximumFileVersion", "65535.65535.65535.65535")
            }

    # 2. Parse Signers
    signers = {}
    for s in root.findall(".//ns:Signers/ns:Signer", ns):
        s_id = s.get("ID")
        if not s_id:
            continue
            
        cert_root_el = s.find("ns:CertRoot", ns)
        cert_root_type = cert_root_el.get("Type", "") if cert_root_el is not None else ""
        cert_root_val = cert_root_el.get("Value", "") if cert_root_el is not None else ""
        
        cert_pub_el = s.find("ns:CertPublisher", ns)
        cert_pub = cert_pub_el.get("Value", "") if cert_pub_el is not None else ""
        
        cert_oem_el = s.find("ns:CertOemID", ns)
        cert_oem = cert_oem_el.get("Value", "") if cert_oem_el is not None else ""
        
        # Associated File Attributes (version blocks, file name blocks)
        fa_refs = [ref.get("RuleID") for ref in s.findall("ns:FileAttribRef", ns)]
        
        signers[s_id] = {
            "id": s_id,
            "name": s.get("Name", ""),
            "cert_root_type": cert_root_type,
            "cert_root_value": cert_root_val,
            "cert_publisher": cert_pub,
            "cert_oem_id": cert_oem,
            "file_attrib_refs": fa_refs
        }

    # 3. Parse Denied Signers
    denied_signer_ids = set()
    for ds in root.findall(".//ns:DeniedSigners/ns:DeniedSigner", ns):
        s_id = ds.get("SignerId")
        if s_id:
            denied_signer_ids.add(s_id)

    blocked_signers = []
    for s_id in denied_signer_ids:
        if s_id in signers:
            signer_info = signers[s_id]
            # Resolve file attributes
            resolved_attribs = []
            for ref in signer_info["file_attrib_refs"]:
                if ref in file_attribs:
                    resolved_attribs.append(file_attribs[ref])
            
            blocked_signers.append({
                "signer_id": s_id,
                "name": signer_info["name"],
                "cert_publisher": signer_info["cert_publisher"],
                "cert_oem_id": signer_info["cert_oem_id"],
                "cert_root_value": signer_info["cert_root_value"],
                "cert_root_type": signer_info["cert_root_type"],
                "file_restrictions": resolved_attribs
            })

    # 4. Parse FileRules (Direct Hash Deny rules)
    hash_blocks = []
    # FileRules contains Deny tags
    for deny in root.findall(".//ns:FileRules/ns:Deny", ns):
        friendly_name = deny.get("FriendlyName", "")
        hash_val = deny.get("Hash", "")
        deny_id = deny.get("ID", "")
        
        # 1. Determine file name
        file_name = deny.get("FileName", "")
        if not file_name and friendly_name:
            if "\\" in friendly_name:
                file_name = friendly_name.split("\\")[0].strip()
            else:
                parts = friendly_name.split(" Hash ")
                file_name = parts[0].strip()
        
        # Strip subdirectory prefixes or spaces if they remained
        if file_name:
            file_name = os.path.basename(file_name)
            
        if not file_name and deny_id:
            # Fallback to ID
            clean_id = deny_id.replace("ID_DENY_", "")
            driver_part = re.sub(r'_(SHA(1|256))(_PAGE)?(_\d+)?$', '', clean_id, flags=re.IGNORECASE)
            file_name = f"{driver_part.lower()}.sys"
            
        if not file_name:
            file_name = "Unknown"
            
        # 2. Determine rule type & hash type
        if hash_val:
            # It's a hash block rule!
            # Determine base hash type by hex length
            val_len = len(hash_val)
            if val_len == 40:
                base_type = "SHA1"
            elif val_len == 64:
                base_type = "SHA256"
            else:
                base_type = "Unknown Hash"
                
            # Check for page hash
            is_page = False
            if "page" in friendly_name.lower() or "_page" in deny_id.lower():
                is_page = True
                
            hash_type = f"{base_type} (Page)" if is_page else base_type
            display_val = hash_val
        else:
            # It's a Filename/Version range block!
            min_ver = deny.get("MinimumFileVersion", "0.0.0.0")
            max_ver = deny.get("MaximumFileVersion", "65535.65535.65535.65535")
            hash_type = "Version Block"
            display_val = f"v{min_ver} - v{max_ver}"

        hash_blocks.append({
            "id": deny_id,
            "friendly_name": friendly_name,
            "filename": file_name,
            "hash_value": display_val,
            "hash_type": hash_type
        })

    return {
        "version": version,
        "blocked_signers": blocked_signers,
        "hash_blocks": hash_blocks
    }


def perform_search(data, search_query):
    """Filters results by a search query (case-insensitive)."""
    q = search_query.lower()
    
    filtered_hashes = []
    for h in data["hash_blocks"]:
        if (q in h["filename"].lower() or 
            q in h["friendly_name"].lower() or 
            q in h["hash_value"].lower()):
            filtered_hashes.append(h)
            
    filtered_signers = []
    for s in data["blocked_signers"]:
        # Match signer name, publisher, oem id, or any of its file attributes
        file_match = any(q in f["file_name"].lower() or q in f["friendly_name"].lower() for f in s["file_restrictions"])
        if (q in s["name"].lower() or 
            q in s["cert_publisher"].lower() or 
            q in s["cert_oem_id"].lower() or 
            q in s["cert_root_value"].lower() or
            file_match):
            filtered_signers.append(s)

    return {
        "version": data["version"],
        "blocked_signers": filtered_signers,
        "hash_blocks": filtered_hashes
    }


def output_text(data, use_color=True, summary_only=False, show_all=False):
    """Prints a beautiful summary and tables to the CLI."""
    print(get_colored_text(f"[*] Policy Version: {data['version']}", COLOR_BOLD + COLOR_YELLOW, use_color))
    print(get_colored_text("-" * 65, COLOR_BOLD, use_color))
    
    # 1. Summary Metrics
    print(get_colored_text(f" {COLOR_BOLD}Blocklist Summary Statistics:{COLOR_RESET if use_color else ''}", COLOR_CYAN, use_color))
    
    unique_drivers = sorted(list(set(h["filename"] for h in data["hash_blocks"])))
    sha256_count = sum(1 for h in data["hash_blocks"] if "sha256" in h["hash_type"].lower())
    sha1_count = sum(1 for h in data["hash_blocks"] if "sha1" in h["hash_type"].lower())
    version_blocks = sum(1 for h in data["hash_blocks"] if "version block" in h["hash_type"].lower())
    
    print(f"  • Total Blocked Signers/Publishers : {get_colored_text(len(data['blocked_signers']), COLOR_YELLOW, use_color)}")
    print(f"  • Total Driver File/Hash Rules     : {get_colored_text(len(data['hash_blocks']), COLOR_YELLOW, use_color)}")
    print(f"    - SHA256 Hashes                  : {sha256_count}")
    print(f"    - SHA1 Hashes                    : {sha1_count}")
    print(f"    - Version Range Blocks           : {version_blocks}")
    print(f"  • Unique Blocked Driver Names (est): {get_colored_text(len(unique_drivers), COLOR_YELLOW, use_color)}")
    print(get_colored_text("-" * 65, COLOR_BOLD, use_color))

    if summary_only:
        return

    # 2. Blocked Signers
    if data["blocked_signers"]:
        print(get_colored_text(f"\n[+] Blocked Signers/Publishers ({len(data['blocked_signers'])}):", COLOR_GREEN, use_color))
        print(f"{pad_string('Name/Subject', 45)} | {pad_string('Publisher/OEM Reference', 35)} | Restrictions")
        print("-" * 105)
        for s in sorted(data["blocked_signers"], key=lambda x: x["name"]):
            name = pad_string(s["name"], 45)
            ref_val = s["cert_publisher"] or s["cert_oem_id"] or "N/A"
            ref = pad_string(ref_val, 35)
            
            restr = "All Drivers"
            if s["file_restrictions"]:
                files = [f["file_name"] for f in s["file_restrictions"] if f.get("file_name")]
                restr = f"Specific files: {', '.join(files[:2])}"
                if len(files) > 2:
                    restr += f" (+{len(files)-2} more)"
            
            print(f"{name} | {ref} | {restr}")
            
    # 3. Blocked Driver Hashes
    if data["hash_blocks"]:
        print(get_colored_text(f"\n[+] Blocked Driver Hashes ({len(data['hash_blocks'])}):", COLOR_GREEN, use_color))
        # Print top 50 as a sample if it's too large, or print all if requested or searching
        sample_size = len(data["hash_blocks"])
        is_sample = False
        
        # If no search is applied and size is very large, truncate for CLI readability
        if sample_size > 100 and not show_all:
            sample_size = 50
            is_sample = True
            
        print(f"{pad_string('Driver/Friendly Name', 45)} | {pad_string('Hash Type', 15)} | Hash Value")
        print("-" * 115)
        for h in data["hash_blocks"][:sample_size]:
            fname = pad_string(h["filename"], 45)
            htype = pad_string(h["hash_type"], 15)
            hval = h["hash_value"]
            print(f"{fname} | {htype} | {hval}")
            
        if is_sample:
            print(get_colored_text(f"\n... Showing first 50 of {len(data['hash_blocks'])} hashes. Use -a / --all to list all in text mode, or JSON/CSV formats. ...", COLOR_YELLOW, use_color))


def output_json(data, summary_only=False):
    """Outputs data in beautiful JSON structure."""
    if summary_only:
        unique_drivers = sorted(list(set(h["filename"] for h in data["hash_blocks"])))
        sha256_count = sum(1 for h in data["hash_blocks"] if "sha256" in h["hash_type"].lower())
        sha1_count = sum(1 for h in data["hash_blocks"] if "sha1" in h["hash_type"].lower())
        version_blocks = sum(1 for h in data["hash_blocks"] if "version block" in h["hash_type"].lower())
        return json.dumps({
            "version": data["version"],
            "summary": {
                "total_blocked_signers": len(data["blocked_signers"]),
                "total_driver_file_rules": len(data["hash_blocks"]),
                "sha256_hashes": sha256_count,
                "sha1_hashes": sha1_count,
                "version_range_blocks": version_blocks,
                "unique_blocked_driver_names": len(unique_drivers)
            }
        }, indent=2)
    return json.dumps(data, indent=2)


def output_csv(data, summary_only=False):
    """Converts data into CSV format representation."""
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Version row
    writer.writerow(["# Microsoft HVCI Vulnerable Driver Blocklist"])
    writer.writerow([f"# Policy Version: {data['version']}"])
    writer.writerow([])
    
    if summary_only:
        unique_drivers = sorted(list(set(h["filename"] for h in data["hash_blocks"])))
        sha256_count = sum(1 for h in data["hash_blocks"] if "sha256" in h["hash_type"].lower())
        sha1_count = sum(1 for h in data["hash_blocks"] if "sha1" in h["hash_type"].lower())
        version_blocks = sum(1 for h in data["hash_blocks"] if "version block" in h["hash_type"].lower())
        writer.writerow(["Metric", "Value"])
        writer.writerow(["Total Blocked Signers/Publishers", len(data["blocked_signers"])])
        writer.writerow(["Total Driver File Rules", len(data["hash_blocks"])])
        writer.writerow(["SHA256 Hashes", sha256_count])
        writer.writerow(["SHA1 Hashes", sha1_count])
        writer.writerow(["Version Range Blocks", version_blocks])
        writer.writerow(["Unique Blocked Driver Names (est)", len(unique_drivers)])
        return output.getvalue()
    
    # Write Hash blocks
    writer.writerow(["--- HASH BLOCKS ---"])
    writer.writerow(["ID", "Filename", "FriendlyName", "HashType", "HashValue"])
    for h in data["hash_blocks"]:
        writer.writerow([h["id"], h["filename"], h["friendly_name"], h["hash_type"], h["hash_value"]])
        
    writer.writerow([])
    
    # Write Blocked Signers
    writer.writerow(["--- BLOCKED SIGNERS ---"])
    writer.writerow(["SignerID", "Name", "CertPublisher", "CertOemID", "CertRootType", "CertRootValue", "FileRestrictions"])
    for s in data["blocked_signers"]:
        file_restr = ";".join([f"{f['file_name']}({f['min_version']}-{f['max_version']})" for f in s["file_restrictions"]])
        writer.writerow([
            s["signer_id"], 
            s["name"], 
            s["cert_publisher"], 
            s["cert_oem_id"], 
            s["cert_root_type"], 
            s["cert_root_value"], 
            file_restr
        ])
        
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(
        description="Download and parse Microsoft's Vulnerable Driver Blocklist (HVCI)."
    )
    parser.add_argument(
        "-u", "--url",
        default=DEFAULT_BLOCKLIST_URL,
        help=f"URL to download the blocklist ZIP from (default: {DEFAULT_BLOCKLIST_URL})"
    )
    parser.add_argument(
        "-f", "--file",
        help="Path to a local ZIP file or extracted DriverPolicy_Enforced.xml file"
    )
    parser.add_argument(
        "-o", "--output",
        help="Path to save the parsed output file (uses --format to determine format if no extension matched)"
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format to use (default: text)"
    )
    parser.add_argument(
        "-s", "--search",
        help="Search query to filter drivers, hashes, or signers"
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Display only the summary statistics"
    )
    parser.add_argument(
        "-a", "--all",
        action="store_true",
        help="Show all items in text mode (disables truncation)"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output"
    )
    
    args = parser.parse_args()
    
    use_color = not args.no_color and sys.stdout.isatty()
    
    xml_content = None

    # Load XML content from file or download
    if args.file:
        if not os.path.exists(args.file):
            print(get_colored_text(f"[!] Input file not found: {args.file}", COLOR_RED, use_color), file=sys.stderr)
            sys.exit(1)
            
        if args.file.endswith(".xml"):
            print(get_colored_text(f"[*] Reading local XML file: {args.file}", COLOR_CYAN, use_color), file=sys.stderr)
            with open(args.file, "rb") as f:
                xml_content = f.read()
        else:
            # Assume it's a zip file
            print(get_colored_text(f"[*] Reading local ZIP archive: {args.file}", COLOR_CYAN, use_color), file=sys.stderr)
            try:
                with zipfile.ZipFile(args.file) as z:
                    xml_content = z.read("VulnerableDriverBlockList/DriverPolicy_Enforced.xml")
            except Exception as e:
                print(get_colored_text(f"[!] Error reading zip file: {e}", COLOR_RED, use_color), file=sys.stderr)
                sys.exit(1)
    else:
        # Download blocklist
        zip_bytes = download_blocklist(args.url, use_color)
        try:
            with zipfile.ZipFile(zip_bytes) as z:
                xml_content = z.read("VulnerableDriverBlockList/DriverPolicy_Enforced.xml")
        except Exception as e:
            print(get_colored_text(f"[!] Error extracting ZIP content: {e}", COLOR_RED, use_color), file=sys.stderr)
            sys.exit(1)

    # Parse XML data
    parsed_data = parse_xml_policy(xml_content, use_color)
    
    # Apply search filter if specified
    if args.search:
        parsed_data = perform_search(parsed_data, args.search)
        if args.format == "text":
            print(get_colored_text(f"[*] Applied search filter: '{args.search}'", COLOR_YELLOW, use_color), file=sys.stderr)
            
    # Formatting output
    if args.format == "json":
        out_content = output_json(parsed_data, summary_only=args.summary_only)
        if not args.output:
            print(out_content)
    elif args.format == "csv":
        out_content = output_csv(parsed_data, summary_only=args.summary_only)
        if not args.output:
            print(out_content)
    else:
        # Text format
        out_content = None
        output_text(parsed_data, use_color=use_color, summary_only=args.summary_only, show_all=args.all)

    # Save to output file if requested
    if args.output:
        # Determine format from extension if not explicitly requested
        fmt = args.format
        if not args.format:
            if args.output.endswith(".json"):
                fmt = "json"
                out_content = output_json(parsed_data, summary_only=args.summary_only)
            elif args.output.endswith(".csv"):
                fmt = "csv"
                out_content = output_csv(parsed_data, summary_only=args.summary_only)
            else:
                fmt = "text"
                old_stdout = sys.stdout
                buffer = io.StringIO()
                sys.stdout = buffer
                output_text(parsed_data, use_color=False, summary_only=args.summary_only, show_all=args.all)
                sys.stdout = old_stdout
                out_content = buffer.getvalue()
        else:
            # We already generated out_content
            if fmt == "text":
                old_stdout = sys.stdout
                buffer = io.StringIO()
                sys.stdout = buffer
                output_text(parsed_data, use_color=False, summary_only=args.summary_only, show_all=args.all)
                sys.stdout = old_stdout
                out_content = buffer.getvalue()

        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out_content)
            if args.format == "text":
                print(get_colored_text(f"\n[+] Results saved to: {args.output}", COLOR_GREEN, use_color))
        except Exception as e:
            print(get_colored_text(f"[!] Error writing output file: {e}", COLOR_RED, use_color), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
