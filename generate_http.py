# Save as generate_http.py
import requests
import time

print("Generating HTTP traffic with sensitive data...")

# Test URLs with sensitive data
test_urls = [
    "http://localhost:8000/login?username=admin&password=MySecret123",
    "http://localhost:8000/api",
    "http://localhost:8000/profile",
    "http://localhost:8000/register?email=student@university.edu&token=xyz789"
]

# Headers for different requests
headers_list = [
    {},
    {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.Token123"},
    {"Cookie": "sessionId=ABC123XYZ"},
    {}
]

for url, headers in zip(test_urls, headers_list):
    try:
        print(f"Requesting: {url}")
        response = requests.get(url, headers=headers, timeout=2)
        print(f"  Status: {response.status_code}")
    except Exception as e:
        print(f"  Error: {e}")
    time.sleep(0.5)

print("\nTraffic generation complete!")

