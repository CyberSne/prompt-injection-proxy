# Prompt Injection Proxy & PII Leak Interceptor

An inline, low-latency API proxy designed to sit between application logic and LLMs (such as OpenAI or custom hosted endpoints). It detects prompt injection attack vectors on incoming requests and scrubs sensitive PII from outbound responses in real time.

## 🚀 Key Features

* **Inbound Prompt Guard:** Inspects user prompts against heuristic and regex signature rules for injection/jailbreak patterns.
* **Outbound PII Redaction:** Automatically redacts credit card numbers, email addresses, and API keys before returning responses to the client.
* **Mock Mode Support:** Built-in offline testing handler to simulate LLM responses without requiring active upstream API tokens.

## 🛠️ Quick Start

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/prompt-injection-proxy.git](https://github.com/YOUR_USERNAME/prompt-injection-proxy.git)
   cd prompt-injection-proxy