from nmap_scan import scan_ports
from shodan_lookup import shodan_lookup
from sql_injection_test import test_sql_injection
from cve_scanner import check_cve

def main():
    print("""
==============================
    VulnScan v1.0
    Ethical Hacking Tool
==============================
1. Nmap Port Scan
2. Shodan Lookup
3. SQL Injection Test
4. CVE Scanner
5. Exit
""")

    while True:
        choice = input("Select an option (1-5): ")

        if choice == '1':
            target_ip = input("Enter target IP (e.g. scanme.nmap.org): ")
            ports = input("Enter port range (default 1-1024): ") or "1-1024"
            results = scan_ports(target_ip, ports)

            print("\n[+] Scan Results:")
            for port, info in results.items():
                print(f"Port {port}: {info['service']} ({info['state']})")

        elif choice == '2':
            api_key = input("Enter your API key: ")
            target_ip = input("Enter target IP: ")
            results = shodan_lookup(target_ip, api_key)

            print("\n[+] Shodan Results:")
            if results:
                print(f"IP: {results['ip']}")
                print(f"Organization: {results['org']}")
                print(f"Operating System: {results['os']}")
                print("Open Ports:")
                for port_info in results['ports']:
                    print(f"    Port {port_info['port']}: {port_info['service']}")
                if results['cves']:
                    print("CVEs Found:")
                    for cve in results['cves']:
                        print(f"    {cve}")
            else:
                print("No data retrieved.")

        elif choice == '3':
            url = input("Enter target URL with Parameter (e.g. http://testphp.vulnweb.com/listproducts.php?cat=1): ")
            test_sql_injection(url)

        elif choice == '4':
            api_key = input("Enter your API key: ")
            service = input("Enter service name (e.g. apache): ")
            version = input("Enter service version (e.g. 2.4.29): ")
            results = check_cve(service, version, api_key)

        elif choice == '5':
            print("Goodbye!")
            break

        else:
            print("Invalid choice. Please select a valid option.")


if __name__ == "__main__":
    main()