import nmap

def scan_ports(target_ip, ports='1-1024'):
    """
    Scans the target IP for open ports and returns service details.
    
    Args:
        target_ip (str): The IP address to scan.
        ports (str): Port range to scan, default is 1-1024.

    Returns:
        dict: Dictionary containing open ports with their service name and state.
    """
    # Initialize the nmap PortScanner
    nm = nmap.PortScanner()
    
    print(f"[+] Starting Nmap scan on {target_ip} for ports {ports}...")
    
    # Perform the scan
    nm.scan(target_ip, ports)
    
    results = {}
    
    # Loop through all hosts found (usually only one)
    for host in nm.all_hosts():
        print(f"[*] Host: {host} ({nm[host].hostname()})")
        print(f"[*] State: {nm[host].state()}")
        
        # Loop through all protocols (tcp/udp)
        for proto in nm[host].all_protocols():
            print(f"[+] Protocol: {proto}")
            
            lport = nm[host][proto].keys()
            for port in sorted(lport):
                service = nm[host][proto][port]['name']
                state = nm[host][proto][port]['state']
                
                print(f"    Port: {port}\tState: {state}\tService: {service}")
                
                results[port] = {
                    'service': service,
                    'state': state
                }
    return results

if __name__ == "__main__":
    target = "scanme.nmap.org"
    scan_ports(target)