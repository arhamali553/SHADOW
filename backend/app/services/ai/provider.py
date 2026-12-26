"""Provider-independent AI client architecture.

Defines the base AIProvider interface and an OpenAI-compatible
implementation. Providers are configured via environment variables
and selected at runtime. No API keys are hard-coded in source.
"""

import json
import logging
from abc import ABC, abstractmethod
from typing import Optional

import httpx2

from app.core.config import settings

logger = logging.getLogger(__name__)


class AIProviderError(Exception):
    """Base exception for AI provider errors."""


class AIProviderConnectionError(AIProviderError):
    """Raised when the AI provider cannot be reached."""


class AIProviderAuthenticationError(AIProviderError):
    """Raised when AI provider authentication fails."""


class AIProviderRateLimitError(AIProviderError):
    """Raised when the AI provider rate limit is exceeded."""


class AIProvider(ABC):
    """Abstract base class for AI providers.

    Subclasses must implement:
    - check_connection(): Verify the provider is reachable
    - chat_completion(): Send a chat request and get a response
    - stream_chat_completion(): Send a streaming chat request
    - estimate_tokens(): Estimate token count for text
    """

    def __init__(self, api_url: str, api_key: str, model: str, timeout: int = 30) -> None:
        self.api_url = api_url
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._client: Optional[httpx2.AsyncClient] = None

    @property
    def client(self) -> httpx2.AsyncClient:
        """Get or create the HTTP client."""
        if self._client is None:
            self._client = httpx2.AsyncClient(timeout=self.timeout)
        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    @abstractmethod
    async def check_connection(self) -> dict:
        """Check provider connectivity. Returns status dict."""

    @abstractmethod
    async def chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
        stream: bool = False,
    ) -> dict:
        """Send a chat completion request."""

    @abstractmethod
    async def stream_chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
    ):
        """Stream a chat completion request. Yields text chunks."""

    @abstractmethod
    def estimate_tokens(self, text: str) -> int:
        """Estimate token count for text."""


class OpenAICompatibleProvider(AIProvider):
    """OpenAI-compatible AI provider.

    Supports OpenAI, Azure OpenAI, Ollama, and any provider that
    implements the OpenAI chat completions API.
    """

    def __init__(
        self,
        api_url: str,
        api_key: str,
        model: str,
        timeout: int = 30,
        provider_type: str = "openai",
    ) -> None:
        super().__init__(api_url, api_key, model, timeout)
        self.provider_type = provider_type

    def _headers(self) -> dict:
        """Build request headers with API key authentication."""
        headers = {
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.provider_type == "azure_openai":
            headers["api-key"] = self.api_key
        return headers

    async def check_connection(self) -> dict:
        """Check provider connectivity by listing models or a minimal request."""
        # Guard: do not make HTTP requests when the provider is not configured.
        # This prevents repeated /v1/models 404 errors when AI_API_KEY is empty.
        if not self.api_key:
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": "AI_API_KEY is not configured",
            }
        try:
            # Try models endpoint first (lightweight)
            url = f"{self.api_url.rstrip('/')}/models"
            response = await self.client.get(url, headers=self._headers())
            if response.status_code == 200:
                return {
                    "connected": True,
                    "provider": self.provider_type,
                    "model": self.model,
                    "error_message": None,
                }
            # Fallback: try a minimal chat completion
            return await self._test_chat()
        except httpx2.HTTPStatusError as e:
            if e.response.status_code == 401:
                return {
                    "connected": False,
                    "provider": self.provider_type,
                    "model": self.model,
                    "error_message": "Authentication failed",
                }
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": f"HTTP {e.response.status_code}",
            }
        except httpx2.ConnectError as e:
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": f"Connection refused: {e}",
            }
        except Exception as e:  # noqa: BLE001
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": str(e),
            }

    async def _test_chat(self) -> dict:
        """Test chat completion with a minimal request."""
        try:
            url = f"{self.api_url.rstrip('/')}/chat/completions"
            payload = {
                "model": self.model,
                "messages": [{"role": "user", "content": "Hello"}],
                "max_tokens": 5,
                "temperature": 0,
            }
            response = await self.client.post(url, headers=self._headers(), json=payload)
            if response.status_code == 200:
                return {
                    "connected": True,
                    "provider": self.provider_type,
                    "model": self.model,
                    "error_message": None,
                }
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": f"HTTP {response.status_code}",
            }
        except httpx2.HTTPStatusError as e:
            if e.response.status_code == 401:
                return {
                    "connected": False,
                    "provider": self.provider_type,
                    "model": self.model,
                    "error_message": "Authentication failed",
                }
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": f"HTTP {e.response.status_code}",
            }
        except Exception as e:  # noqa: BLE001
            return {
                "connected": False,
                "provider": self.provider_type,
                "model": self.model,
                "error_message": str(e),
            }

    async def chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
        stream: bool = False,
    ) -> dict:
        """Send a chat completion request to the provider."""
        url = f"{self.api_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": stream,
        }
        response = await self.client.post(url, headers=self._headers(), json=payload)
        if response.status_code == 401:
            raise AIProviderAuthenticationError("Invalid API key")
        if response.status_code == 429:
            raise AIProviderRateLimitError("Rate limit exceeded")
        if response.status_code != 200:
            raise AIProviderError(f"Provider error: HTTP {response.status_code}")
        data = response.json()
        return {
            "content": data.get("choices", [{}])[0].get("message", {}).get("content", ""),
            "input_tokens": data.get("usage", {}).get("prompt_tokens", 0),
            "output_tokens": data.get("usage", {}).get("completion_tokens", 0),
            "total_tokens": data.get("usage", {}).get("total_tokens", 0),
        }

    async def stream_chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
    ):
        """Stream a chat completion request. Yields text chunks."""
        url = f"{self.api_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
        }
        async with self.client.stream(
            "POST", url, headers=self._headers(), json=payload
        ) as response:
            if response.status_code == 401:
                raise AIProviderAuthenticationError("Invalid API key")
            if response.status_code == 429:
                raise AIProviderRateLimitError("Rate limit exceeded")
            if response.status_code != 200:
                raise AIProviderError(f"Provider error: HTTP {response.status_code}")
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data_str = line[6:]
                    if data_str.strip() == "[DONE]":
                        break
                    try:
                        data = json.loads(data_str)
                        chunk = data.get("choices", [{}])[0].get("delta", {}).get("content", "")
                        if chunk:
                            yield chunk
                    except json.JSONDecodeError:
                        continue

    def estimate_tokens(self, text: str) -> int:
        """Estimate token count using a simple heuristic.

        Roughly 4 characters per token for English text.
        """
        if not text:
            return 0
        return max(1, len(text) // 4)


def create_provider(
    provider_type: str | None = None,
    api_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
) -> AIProvider:
    """Factory function to create an AI provider instance.

    Reads configuration from settings if individual arguments are not provided.
    """
    provider_type = provider_type or settings.ai_provider
    api_url = api_url or settings.ai_api_url
    api_key = api_key or settings.ai_api_key
    model = model or settings.ai_model

    if provider_type in ("openai", "azure_openai", "ollama", "custom"):
        return OpenAICompatibleProvider(
            api_url=api_url,
            api_key=api_key or "",
            model=model,
            timeout=settings.ai_timeout_seconds,
            provider_type=provider_type,
        )
    raise AIProviderError(f"Unsupported provider type: {provider_type}")
