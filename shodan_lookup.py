import shodan

def shodan_lookup(target_ip, api_key):
    """
    Looks up target IP information using Shodan API.

    Args:
        target_ip (str): IP address to lookup.
        api_key (str): Your Shodan API key.

    Returns:
        dict: Dictionary containing Shodan data (ports, services, CVEs if any).
    """
    api = shodan.Shodan(api_key)
    results = {}

    try:
        print(f"[+] Querying Shodan for {target_ip}...")
        host = api.host(target_ip)

        print(f"[*] Organization: {host.get('org', 'n/a')}")
        print(f"[*] Operating System: {host.get('os', 'n/a')}")

        open_ports = []
        cve_list = []

        for item in host['data']:
            port = item['port']
            product = item.get('product', 'Unknown')
            print(f"    Port: {port}\tService: {product}")

            open_ports.append({
                'port': port,
                'service': product
            })

            # Extract CVEs if available
            if 'vulns' in item:
                for cve in item['vulns']:
                    cve_list.append(cve)

        results = {
            'ip': host['ip_str'],
            'org': host.get('org', 'n/a'),
            'os': host.get('os', 'n/a'),
            'ports': open_ports,
            'cves': cve_list
        }

        if cve_list:
            print("[!] CVEs Found:")
            for cve in cve_list:
                print(f"    {cve}")

    except shodan.APIError as e:
        print(f"[!] Shodan API Error: {e}")

    return results

if __name__ == "__main__":
    api_key = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    target = "scanme.nmap.org"
    shodan_lookup(target, api_key)