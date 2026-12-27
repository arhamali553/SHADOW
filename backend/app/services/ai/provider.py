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
        """Send a chat completion request to the provider with bounded retries."""
        import asyncio

        url = f"{self.api_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": stream,
        }
        max_attempts = 3
        response = None
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            try:
                async with httpx2.AsyncClient(timeout=self.timeout) as client:
                    response = await client.post(url, headers=self._headers(), json=payload)
            except httpx2.TimeoutException as exc:
                last_exc = exc
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise AIProviderConnectionError("AI provider request timed out") from exc
            except httpx2.ConnectError as exc:
                last_exc = exc
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise AIProviderConnectionError("Unable to reach AI provider") from exc
            except Exception as exc:  # noqa: BLE001
                raise AIProviderError("AI provider request failed") from exc

            if response.status_code in (429, 500, 502, 503, 504) and attempt < max_attempts - 1:
                await asyncio.sleep(0.5 * (attempt + 1))
                continue
            break

        if response is None:
            raise AIProviderConnectionError("Unable to reach AI provider") from last_exc
        if response.status_code in (401, 403):
            raise AIProviderAuthenticationError("Invalid or unauthorized AI API key")
        if response.status_code == 404:
            raise AIProviderError(f"Configured model '{self.model}' is unavailable")
        if response.status_code == 429:
            raise AIProviderRateLimitError("AI provider rate limit or quota exceeded")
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


class GeminiProvider(AIProvider):
    """Official Google Gemini SDK provider (google-genai) with retries & safe errors."""

    def __init__(self, api_key: str, model: str = "gemini-2.5-flash", timeout: int = 30) -> None:
        super().__init__(
            api_url="https://generativelanguage.googleapis.com",
            api_key=api_key,
            model=model,
            timeout=timeout,
        )
        self._sdk_client = None

    def _get_sdk_client(self):
        if self._sdk_client is None:
            from google import genai
            self._sdk_client = genai.Client(api_key=self.api_key)
        return self._sdk_client

    async def check_connection(self) -> dict:
        if not self.api_key:
            return {
                "connected": False,
                "provider": "gemini",
                "model": self.model,
                "error_message": "GEMINI_API_KEY is not configured",
            }
        try:
            import asyncio
            client = self._get_sdk_client()
            models = await asyncio.wait_for(
                asyncio.to_thread(lambda: list(client.models.list())),
                timeout=self.timeout,
            )
            names = [getattr(m, "name", "") for m in models]
            if names and not any(self.model in n for n in names):
                flash_models = [n.split("/")[-1] for n in names if "flash" in n.lower()]
                if flash_models:
                    self.model = flash_models[0]
            return {
                "connected": True,
                "provider": "gemini",
                "model": self.model,
                "error_message": None,
            }
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            low = msg.lower()
            if "401" in low or "403" in low or "api key" in low or "permission" in low:
                err = "Authentication failed (check GEMINI_API_KEY)"
            elif "429" in low or "quota" in low or "resource_exhausted" in low:
                err = "Gemini quota or rate limit exceeded"
            else:
                err = "Unable to connect to Gemini API"
            return {
                "connected": False,
                "provider": "gemini",
                "model": self.model,
                "error_message": err,
            }

    async def chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
        stream: bool = False,
    ) -> dict:
        import asyncio
        from google.genai import types

        if not self.api_key:
            raise AIProviderAuthenticationError("GEMINI_API_KEY is not configured")

        system_parts = [m["content"] for m in messages if m.get("role") == "system" and m.get("content")]
        convo_parts = [
            f"{m.get('role', 'user').upper()}: {m.get('content', '')}"
            for m in messages
            if m.get("role") != "system"
        ]
        prompt_text = "\n\n".join(convo_parts) if convo_parts else "Hello"
        system_instruction = "\n".join(system_parts) if system_parts else None

        config = types.GenerateContentConfig(
            temperature=temperature,
            max_output_tokens=max_tokens,
            system_instruction=system_instruction,
        )

        client = self._get_sdk_client()
        max_attempts = 3
        last_exc: Exception | None = None
        for attempt in range(max_attempts):
            try:
                resp = await asyncio.wait_for(
                    asyncio.to_thread(
                        client.models.generate_content,
                        model=self.model,
                        contents=prompt_text,
                        config=config,
                    ),
                    timeout=self.timeout,
                )
                usage = getattr(resp, "usage_metadata", None)
                in_tok = int(getattr(usage, "prompt_token_count", 0) or 0)
                out_tok = int(getattr(usage, "candidates_token_count", 0) or 0)
                return {
                    "content": getattr(resp, "text", "") or "",
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": in_tok + out_tok,
                }
            except asyncio.TimeoutError as exc:
                last_exc = exc
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise AIProviderConnectionError("Gemini request timed out") from exc
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                low = str(exc).lower()
                if "401" in low or "403" in low or "api key" in low or "invalid" in low:
                    raise AIProviderAuthenticationError("Invalid or unauthorized GEMINI_API_KEY") from exc
                if "404" in low or "not found" in low:
                    raise AIProviderError(f"Configured Gemini model '{self.model}' is unavailable") from exc
                if "429" in low or "quota" in low or "resource_exhausted" in low:
                    if attempt < max_attempts - 1:
                        await asyncio.sleep(0.75 * (attempt + 1))
                        continue
                    raise AIProviderRateLimitError("Gemini rate limit or quota exceeded") from exc
                if attempt < max_attempts - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                raise AIProviderError("Gemini request failed") from exc
        raise AIProviderConnectionError("Gemini request failed") from last_exc

    async def stream_chat_completion(
        self,
        messages: list[dict],
        temperature: float,
        max_tokens: int,
    ):
        res = await self.chat_completion(messages, temperature, max_tokens, stream=False)
        if res.get("content"):
            yield res["content"]

    def estimate_tokens(self, text: str) -> int:
        return max(1, len(text) // 4) if text else 0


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
    api_key = api_key or settings.ai_api_key or settings.gemini_api_key
    model = model or settings.ai_model

    if provider_type == "gemini":
        gemini_model = (
            "gemini-2.5-flash"
            if not model or model == "gpt-3.5-turbo"
            else model
        )
        return GeminiProvider(
            api_key=api_key or "",
            model=gemini_model,
            timeout=settings.ai_timeout_seconds,
        )

    if provider_type in ("openai", "azure_openai", "ollama", "custom"):
        return OpenAICompatibleProvider(
            api_url=api_url,
            api_key=api_key or "",
            model=model,
            timeout=settings.ai_timeout_seconds,
            provider_type=provider_type,
        )
    raise AIProviderError(f"Unsupported provider type: {provider_type}")
