from llm_adapter import OllamaLLMAdapter


adapter = OllamaLLMAdapter(
    model="qwen2.5:1.5b"
)

prompt = """
You are the SENTINEL Security Analyst.

Analyze this security alert:

Alert Type: BRUTE_FORCE
Severity: HIGH
Risk Score: 85
Source IP: 192.168.1.20
User: admin
Host: server-01
Process: sshd

Multiple failed authentication attempts were detected.

Explain:
1. What happened?
2. Why is this suspicious?
3. What should the security analyst investigate next?

Keep the response concise.
"""

result = adapter.analyze(prompt)

print()
print("======================================")
print(" SENTINEL Ollama Adapter Test")
print("======================================")
print()

print("Model:")
print(adapter.model)

print()

print("===== QWEN RESPONSE =====")
print()

print(result["response"])

print()

print("Ollama adapter test: SUCCESS")