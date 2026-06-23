import requests

def check_cve_bsi(service_name, version, api_key):
    url = "https://vulners.com/api/v3/burp/software/"
    headers = {'Content-Type': 'application/json'}

    data = {
        "software": service_name,
        "version": version,
        "type": "software",
        "apiKey": api_key
    }

    print(f"[+] Trying BSI endpoint for {service_name} {version}...")
    try:
        response = requests.post(url, json=data, headers=headers, timeout=10)
        response.raise_for_status()
        result = response.json()

        if result['result'] == 'OK' and result['data']['search']:
            print(f"[!] BSI found {len(result['data']['search'])} vulnerabilities.")
            return [{
                'cve_id': cve.get('id'),
                'title': cve.get('title')
            } for cve in result['data']['search']]
        else:
            print("[-] BSI found no vulnerabilities.")
            return None

    except requests.exceptions.RequestException as e:
        print(f"[!] BSI request failed: {e}")
        return None


def check_cve_generic(service_name, version, api_key):
    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {'Content-Type': 'application/json'}

    params = {
        "query": f"{service_name} {version}",
        "apiKey": api_key
    }

    print(f"[+] Trying generic Lucene search for {service_name} {version}...")
    try:
        response = requests.get(url, params=params, headers=headers, timeout=10)
        response.raise_for_status()
        result = response.json()

        if result['result'] == 'OK' and result['data']['search']:
            print(f"[!] Generic search found {len(result['data']['search'])} vulnerabilities.")
            output = []
            for cve in result['data']['search']:
                cve_id = cve.get('_id', 'No ID')
                source = cve.get('_source', {})
                title = source.get('title', 'No title available')

                print(f"    {cve_id}: {title}")

                output.append({
                    'cve_id': cve_id,
                    'title': title
                })
            return output
        else:
            print("[-] Generic search found no vulnerabilities.")
            return None

    except requests.exceptions.RequestException as e:
        print(f"[!] Generic request failed: {e}")
        return None


def check_cve(service_name, version, api_key):
    # Try BSI first
    results = check_cve_bsi(service_name, version, api_key)

    if not results:
        # Fallback to generic
        results = check_cve_generic(service_name, version, api_key)

    if results:
        for cve in results:
            print(f"    {cve['cve_id']}: {cve['title']}")
    else:
        print("[-] No vulnerabilities found in both BSI and generic search.")

    return results


if __name__ == "__main__":
    api_key = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    service = "apache"
    version = "2.4.29"
    check_cve(service, version, api_key)