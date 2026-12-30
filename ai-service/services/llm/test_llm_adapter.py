from llm_adapter import MockLLMAdapter


prompt = """
Analyze a BRUTE_FORCE security alert using
the supplied SENTINEL evidence.
"""


adapter = MockLLMAdapter()

result = adapter.analyze(
    prompt
)


print()
print("======================================")
print(" SENTINEL LLM Adapter Test")
print("======================================")
print()

for key, value in result.items():

    print(
        f"{key}:"
    )

    print(
        value
    )

    print()


print(
    "LLM adapter test: SUCCESS"
)