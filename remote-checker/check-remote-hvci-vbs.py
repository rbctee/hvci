#!/usr/bin/env python3
"""
Remote HVCI and VBS Checker using WMI/DCOM (Impacket)

This script connects to a remote Windows host via DCOM, queries the
ROOT\\Microsoft\\Windows\\DeviceGuard namespace, and extracts the status
of Virtualization-Based Security (VBS) and Hypervisor-Protected Code Integrity (HVCI).
"""

import argparse
import csv
import getpass
import io
import json
import sys

# Color Palette for Premium CLI output
COLOR_CYAN = "\033[96m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_RED = "\033[91m"
COLOR_RESET = "\033[0m"
COLOR_BOLD = "\033[1m"


def get_colored_text(text, color, use_color=True):
    """Wraps text in ANSI escape sequence if colors are enabled."""
    if use_color:
        return f"{color}{text}{COLOR_RESET}"
    return text

def output_text(target, hvci_status, vbs_status, vbs_code, use_color=True):
    """Prints a beautiful summary to the CLI."""
    print(get_colored_text(f"[*] Enumerating HVCI and VBS on target: {target}", COLOR_BOLD + COLOR_YELLOW, use_color))
    print(get_colored_text("-" * 75, COLOR_BOLD, use_color))

    # Print HVCI
    hvci_color = COLOR_GREEN if hvci_status == "Enabled" else COLOR_RED
    print(f"  • Hypervisor-protected Code Integrity (HVCI) : {get_colored_text(hvci_status, hvci_color, use_color)}")

    # Print VBS
    if vbs_code == 2:
        vbs_color = COLOR_GREEN
    elif vbs_code == 1:
        vbs_color = COLOR_YELLOW
    else:
        vbs_color = COLOR_RED
    print(f"  • Virtualization-Based Security (VBS) Status : {get_colored_text(f'{vbs_status} (Code: {vbs_code})' if vbs_code is not None else vbs_status, vbs_color, use_color)}")
    print(get_colored_text("-" * 75, COLOR_BOLD, use_color))


def output_json(target, hvci_status, vbs_status, vbs_code):
    return json.dumps({
        "target": target,
        "hvci_status": hvci_status,
        "vbs_status": vbs_status,
        "vbs_code": vbs_code
    }, indent=2)


def output_csv(target, hvci_status, vbs_status, vbs_code):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Target", "HVCI Status", "VBS Status", "VBS Code"])
    writer.writerow([target, hvci_status, vbs_status, str(vbs_code) if vbs_code is not None else "N/A"])
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(
        add_help=True,
        description="Connects to a remote host using impacket to query and check HVCI and VBS configuration via WMI."
    )
    parser.add_argument(
        "target",
        help="[[domain/]username[:password]@]<targetName or address>"
    )
    
    # Authentication parameters
    group = parser.add_argument_group("authentication")
    group.add_argument(
        "-hashes",
        metavar="LMHASH:NTHASH",
        help="NTLM hashes, format is LMHASH:NTHASH"
    )
    group.add_argument(
        "-no-pass",
        action="store_true",
        help="don't ask for password (useful for empty passwords or pass-the-hash)"
    )
    group.add_argument(
        "-k",
        action="store_true",
        help="Use Kerberos authentication. Grabs credentials from ccache file (KRB5CCNAME) based on target parameters. If valid credentials cannot be found, it will use the ones specified in the command line"
    )
    group.add_argument(
        "-aesKey",
        metavar="hex key",
        help="AES key to use for Kerberos Authentication (128 or 256 bits)"
    )
    group.add_argument(
        "-dc-ip",
        metavar="ip address",
        help="IP Address of the domain controller. If omitted it will use the domain part (Kerberos only)"
    )
    group.add_argument(
        "-target-ip",
        metavar="ip address",
        help="IP Address of the target machine. If omitted it will use the targetName/address parameter"
    )
    group.add_argument(
        "-rpc-auth-level",
        choices=["default", "integrity", "privacy"],
        default="default",
        help="RPC authentication level (default: default)"
    )

    # General options
    gen = parser.add_argument_group("general")
    gen.add_argument(
        "-o", "--output",
        help="Path to save the output results"
    )
    gen.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format to use (default: text)"
    )
    gen.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output"
    )
    gen.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()
    
    use_color = not args.no_color and sys.stdout.isatty()

    from impacket.examples.utils import parse_target
    domain, username, password, address = parse_target(args.target)

    if domain is None:
        domain = ""

    if password == "" and username != "" and not args.no_pass and args.hashes is None and args.aesKey is None:
        password = getpass.getpass("Password:")

    target_ip = args.target_ip if args.target_ip else address

    if args.verbose:
        print(get_colored_text(f"[*] Parsed Target: Domain={domain}, Username={username}, Target IP={target_ip}", COLOR_CYAN, use_color))
        print(get_colored_text("[*] Initiating DCOM / WMI Connection...", COLOR_CYAN, use_color))

    # Lazy load impacket inside main to only throw import errors when executing, rather than parsing args
    try:
        from impacket.dcerpc.v5.dcomrt import DCOMConnection, INTERFACE
        from impacket.dcerpc.v5.dcom import wmi
        from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_LEVEL_PKT_INTEGRITY
        from impacket.dcerpc.v5.dtypes import NULL
    except ImportError as e:
        print(get_colored_text(f"[!] Error: impacket library is not installed. Run 'pip install impacket' or 'uv pip install impacket'. Detail: {e}", COLOR_RED, use_color), file=sys.stderr)
        sys.exit(1)

    lmhash = ""
    nthash = ""
    if args.hashes is not None:
        try:
            lmhash, nthash = args.hashes.split(":")
        except ValueError:
            print(get_colored_text("[!] Error: Hashes must be in LMHASH:NTHASH format.", COLOR_RED, use_color), file=sys.stderr)
            sys.exit(1)

    try:
        dcom = DCOMConnection(
            target_ip,
            username,
            password,
            domain,
            lmhash,
            nthash,
            args.aesKey,
            oxidResolver=True,
            doKerberos=args.k,
            kdcHost=args.dc_ip
        )
    except Exception as e:
        print(get_colored_text(f"[!] DCOM Connection Connection Error: {e}", COLOR_RED, use_color), file=sys.stderr)
        sys.exit(1)

    hvci_status = "Disabled (Could not query)"
    vbs_status = "Disabled (Could not query)"
    vbs_code = None

    try:
        iInterface = dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
        iWbemLevel1Login = wmi.IWbemLevel1Login(iInterface)
        
        # Connect to ROOT namespace first
        root_namespace = "//./ROOT"
        if args.verbose:
            print(get_colored_text(f"[*] Connecting to generic root namespace: {root_namespace}...", COLOR_CYAN, use_color))
        
        iWbemServices = iWbemLevel1Login.NTLMLogin(root_namespace, NULL, NULL)
        if args.rpc_auth_level == "integrity":
            iWbemServices.get_dce_rpc().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_INTEGRITY)
        elif args.rpc_auth_level == "privacy":
            iWbemServices.get_dce_rpc().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
            
        # Dynamically enter the nested sub-namespaces
        for sub_ns in ["Microsoft", "Windows", "DeviceGuard"]:
            if args.verbose:
                print(get_colored_text(f"[*] Navigating into sub-namespace: {sub_ns}...", COLOR_CYAN, use_color))
            # Suppress the hardcoded resp.dump() in impacket's OpenNamespace
            import contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                resp = iWbemServices.OpenNamespace(sub_ns)
            next_services = wmi.IWbemServices(
                INTERFACE(
                    iWbemServices.get_cinstance(),
                    b"".join(resp["ppWorkingNamespace"]["abData"]),
                    iWbemServices.get_ipidRemUnknown(),
                    target=iWbemServices.get_target()
                )
            )
            iWbemServices.RemRelease()
            iWbemServices = next_services
            
            if args.rpc_auth_level == "integrity":
                iWbemServices.get_dce_rpc().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_INTEGRITY)
            elif args.rpc_auth_level == "privacy":
                iWbemServices.get_dce_rpc().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

        iWbemLevel1Login.RemRelease()
        
        query = "SELECT SecurityServicesConfigured, VirtualizationBasedSecurityStatus FROM Win32_DeviceGuard"
        if args.verbose:
            print(get_colored_text(f"[*] Executing query: {query}", COLOR_CYAN, use_color))
            
        iEnumWbemClassObject = iWbemServices.ExecQuery(query)
        
        while True:
            try:
                pEnum = iEnumWbemClassObject.Next(0xffffffff, 1)[0]
                record = pEnum.getProperties()
                
                if args.verbose:
                    print(get_colored_text(f"[*] Retrieved WMI properties: {record}", COLOR_CYAN, use_color))

                # Parse HVCI Status
                if "SecurityServicesConfigured" in record:
                    services_val = record["SecurityServicesConfigured"]["value"]
                    if services_val is not None:
                        if not isinstance(services_val, (list, tuple)):
                            services_val = [services_val]
                        if 2 in services_val:
                            hvci_status = "Enabled"
                        else:
                            hvci_status = "Disabled"
                    else:
                        hvci_status = "Disabled (No services configured)"
                else:
                    hvci_status = "Disabled (Property SecurityServicesConfigured not found)"

                # Parse VBS Status
                if "VirtualizationBasedSecurityStatus" in record:
                    vbs_val = record["VirtualizationBasedSecurityStatus"]["value"]
                    if vbs_val is not None:
                        vbs_code = int(vbs_val)
                        if vbs_code == 0:
                            vbs_status = "Disabled"
                        elif vbs_code == 1:
                            vbs_status = "Enabled but not running"
                        elif vbs_code == 2:
                            vbs_status = "Running"
                        else:
                            vbs_status = f"Unknown ({vbs_code})"
                    else:
                        vbs_status = "Unknown (Value is None)"
                else:
                    vbs_status = "Unknown (Property VirtualizationBasedSecurityStatus not found)"
                
            except Exception as e:
                if "S_FALSE" in str(e):
                    break
                else:
                    raise
        
        iEnumWbemClassObject.RemRelease()
        iWbemServices.RemRelease()
        dcom.disconnect()

    except Exception as e:
        print(get_colored_text(f"[!] Error querying remote WMI status: {e}", COLOR_RED, use_color), file=sys.stderr)
        try:
            dcom.disconnect()
        except Exception:
            pass
        sys.exit(1)

    # Determine outputs
    if args.format == "json":
        out_content = output_json(address, hvci_status, vbs_status, vbs_code)
        if not args.output:
            print(out_content)
    elif args.format == "csv":
        out_content = output_csv(address, hvci_status, vbs_status, vbs_code)
        if not args.output:
            print(out_content)
    else:
        out_content = None
        output_text(address, hvci_status, vbs_status, vbs_code, use_color=use_color)

    # Save to output file if requested
    if args.output:
        # Determine format from extension if not explicitly requested
        fmt = args.format
        if not args.format:
            if args.output.endswith(".json"):
                fmt = "json"
                out_content = output_json(address, hvci_status, vbs_status, vbs_code)
            elif args.output.endswith(".csv"):
                fmt = "csv"
                out_content = output_csv(address, hvci_status, vbs_status, vbs_code)
            else:
                fmt = "text"
                old_stdout = sys.stdout
                buffer = io.StringIO()
                sys.stdout = buffer
                output_text(address, hvci_status, vbs_status, vbs_code, use_color=False)
                sys.stdout = old_stdout
                out_content = buffer.getvalue()
        else:
            if fmt == "text":
                old_stdout = sys.stdout
                buffer = io.StringIO()
                sys.stdout = buffer
                output_text(address, hvci_status, vbs_status, vbs_code, use_color=False)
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
