
from sentinelx.detection import detect_brute_force


# Test the detection engine using a source IP from our local events
test_ip = "127.0.0.1"

result = detect_brute_force(test_ip)

# Display the detection result
print("\nSENTINELX - THREAT DETECTION TEST")
print("-" * 45)
print(f"Source IP: {result['source_ip']}")
print(f"Failed attempts: {result['failed_attempts']}")
print(f"Security status: {result['status']}")
print(f"Analysis: {result['message']}")
