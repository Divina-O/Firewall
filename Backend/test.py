import requests
import base64
import sys

API_KEY = "a5e36efb6319e8f0729f00dc982fa28b72dafbcc96daca534c90831d6b7420cc"
headers = {"x-apikey": API_KEY}

# Test IP scan
print("Testing IP scan...")
resp = requests.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", headers=headers, timeout=10)
print(f"Status: {resp.status_code}")
if resp.status_code == 200:
    data = resp.json()
    stats = data['data']['attributes']['last_analysis_stats']
    print(f"Malicious: {stats.get('malicious', 0)}, Suspicious: {stats.get('suspicious', 0)}")
else:
    print(f"Error: {resp.text}")

# Test domain scan
print("\nTesting domain scan...")
resp = requests.get("https://www.virustotal.com/api/v3/domains/google.com", headers=headers, timeout=10)
print(f"Status: {resp.status_code}")
if resp.status_code == 200:
    data = resp.json()
    stats = data['data']['attributes']['last_analysis_stats']
    print(f"Malicious: {stats.get('malicious', 0)}, Suspicious: {stats.get('suspicious', 0)}")
else:
    print(f"Error: {resp.text}")