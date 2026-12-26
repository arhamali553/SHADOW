"""AI-powered security assistant services package.

Provides:
- Provider-independent AI architecture (OpenAI, Azure OpenAI, Anthropic, Ollama, custom)
- Sensitive data redaction before sending to external AI providers
- Prompt injection safeguards for assessment evidence
- Conversation history management via MongoDB
- Token usage monitoring and configurable request limits
- Streaming responses where supported

The AI assistant is advisory-only: no autonomous command execution,
exploitation, or unrestricted scanning is permitted.
"""
