from services.feature_extractor import FeatureExtractor


raw_log = {
    "timestamp": 1759300000.0,
    "source_ip": "192.168.1.20",
    "destination_ip": "192.168.1.10",
    "source_port": 54321,
    "destination_port": 22,
    "protocol": "TCP",
    "failed_attempts": 15,
    "successful_attempts": 2,
    "request_count": 20,
    "response_size": 4096,
    "suspicious": 1,
    "unauthorized": 0,
    "risk_score": 85.0,
    "user": "admin",
    "host": "server-01",
    "process": "sshd"
}


features = FeatureExtractor.extract(raw_log)

vector = FeatureExtractor.to_vector(features)

print()
print("ML Feature Vector:")
print(vector)


print("===== SENTINEL FEATURE EXTRACTION TEST =====")
print()

print("Source IP:", features.source_ip)
print("Destination IP:", features.destination_ip)
print("Source Port:", features.source_port)
print("Destination Port:", features.destination_port)
print("Protocol:", features.protocol)

print("Failed Attempts:", features.failed_attempts)
print("Successful Attempts:", features.successful_attempts)
print("Request Count:", features.request_count)
print("Response Size:", features.response_size)

print("Suspicious:", features.suspicious)
print("Unauthorized:", features.unauthorized)
print("Risk Score:", features.risk_score)

print("User:", features.user)
print("Host:", features.host)
print("Process:", features.process)

print()
print("Feature extraction successful!")