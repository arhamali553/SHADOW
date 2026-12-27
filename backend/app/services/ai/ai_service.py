"""AI security assistant service - orchestration and management.

Coordinates:
- AI provider communication (provider-independent architecture)
- Conversation history management via MongoDB
- Context gathering from vulnerability assessments
- Sensitive data redaction before sending to external AI providers
- Prompt injection safeguards for untrusted assessment evidence
- Token usage monitoring and configurable request limits
- Streaming responses where supported

The AI assistant is advisory-only: no autonomous command execution,
exploitation, credential extraction, or unrestricted scanning is permitted.
"""

import threading
from datetime import datetime, timezone
from typing import Optional

from app.core.config import settings
from app.core.database import db
from app.core.dependencies import get_current_user  # noqa: F401  (used for type reference)
from app.crud.ai import (
    COLLECTION_AI_CONVERSATIONS,
    COLLECTION_AI_MESSAGES,
    count_messages_by_conversation,
    create_conversation,
    create_message,
    get_conversation,
    get_conversations_by_owner,
    get_message,
    get_messages_by_conversation,
    update_conversation,
)
from app.crud.vulnerability import get_vulnerabilities_by_owner
from app.models.ai import (
    AIAssistantRequest,
    AIAssistantResponse,
    ConversationResponse,
    MessageResponse,
    ProviderStatus,
    TokenUsage,
)
from app.services.ai.prompt_guard import prompt_guard
from app.services.ai.provider import (
    AIProvider,
    AIProviderAuthenticationError,
    AIProviderConnectionError,
    AIProviderError,
    AIProviderRateLimitError,
    create_provider,
)
from app.services.ai.redactor import redactor

# In-memory provider instance (lazily configured)
_provider: Optional[AIProvider] = None
_provider_lock = threading.Lock()

# Token usage tracking (in-memory, resets on restart)
_token_usage: dict[str, TokenUsage] = {}
_token_lock = threading.Lock()

# Request rate tracking for AI-specific limits
_ai_request_timestamps: dict[str, list[float]] = {}
_ai_request_lock = threading.Lock()

import time  # noqa: E402


def _get_provider() -> Optional[AIProvider]:
    """Get or create the AI provider instance."""
    global _provider
    with _provider_lock:
        if _provider is None and settings.ai_api_key:
            _provider = create_provider()
        return _provider


def _reset_provider() -> None:
    """Reset the provider instance (mainly for testing)."""
    global _provider
    with _provider_lock:
        if _provider:
            import asyncio

            try:
                asyncio.run(_provider.close())
            except Exception:
                pass
        _provider = None


# Public alias for testing
reset_provider = _reset_provider


def _check_ai_rate_limit(user_id: str) -> None:
    """Check AI-specific rate limit for a user."""
    now = time.time()
    with _ai_request_lock:
        _ai_request_timestamps[user_id] = [
            ts for ts in _ai_request_timestamps.get(user_id, [])
            if now - ts < 60
        ]
        if len(_ai_request_timestamps[user_id]) >= settings.ai_requests_per_minute:
            raise AIProviderRateLimitError(
                f"AI request limit exceeded ({settings.ai_requests_per_minute}/minute)"
            )
        _ai_request_timestamps[user_id].append(now)


def _track_token_usage(user_id: str, input_tokens: int, output_tokens: int) -> None:
    """Track token usage for a user."""
    now = datetime.now(timezone.utc)
    with _token_lock:
        if user_id not in _token_usage:
            _token_usage[user_id] = TokenUsage()
        usage = _token_usage[user_id]
        usage.input_tokens += input_tokens
        usage.output_tokens += output_tokens
        usage.total_tokens = usage.input_tokens + usage.output_tokens
        usage.request_count += 1
        usage.last_request_at = now


class AIService:
    """Manages AI assistant conversations and interactions."""

    def __init__(self) -> None:
        pass

    # ------------------------------------------------------------------
    # Provider status
    # ------------------------------------------------------------------

    async def get_provider_status(self) -> ProviderStatus:
        """Get the current AI provider status.

        Verifies actual connectivity via check_connection() when a provider
        is configured, so availability reflects reality rather than just
        presence of an API key.
        """
        configured = bool(settings.ai_api_key)
        provider = _get_provider()

        if not configured:
            return ProviderStatus(
                provider=settings.ai_provider,
                configured=False,
                available=False,
                model=None,
                error_message="AI_API_KEY is not configured",
            )

        if provider is None:
            return ProviderStatus(
                provider=settings.ai_provider,
                configured=True,
                available=False,
                model=settings.ai_model,
                error_message="Provider initialization failed",
            )

        # Verify actual connectivity (async-safe: this route is awaited).
        connection = await provider.check_connection()
        return ProviderStatus(
            provider=settings.ai_provider,
            configured=True,
            available=connection.get("connected", False),
            model=settings.ai_model,
            error_message=connection.get("error_message"),
        )

    # ------------------------------------------------------------------
    # Conversation management
    # ------------------------------------------------------------------

    def create_conversation(
        self,
        title: str,
        owner_id: str,
        target: str | None = None,
    ) -> dict:
        """Create a new AI conversation."""
        conversation_data = {
            "title": title,
            "target": target,
            "status": "active",
            "owner_id": owner_id,
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        }
        inserted_id = create_conversation(conversation_data)
        return {
            "id": str(inserted_id),
            "title": title,
            "target": target,
            "status": "active",
            "owner_id": owner_id,
            "created_at": conversation_data["created_at"],
            "updated_at": conversation_data["updated_at"],
            "message_count": 0,
        }

    def list_conversations(self, owner_id: str) -> list[dict]:
        """List all conversations owned by a user."""
        conversations = get_conversations_by_owner(owner_id)
        result = []
        for conv in conversations:
            msg_count = count_messages_by_conversation(conv.get("id", ""))
            result.append({
                "id": conv.get("id", ""),
                "title": conv.get("title", ""),
                "target": conv.get("target"),
                "status": conv.get("status", "active"),
                "owner_id": conv.get("owner_id", ""),
                "created_at": conv.get("created_at"),
                "updated_at": conv.get("updated_at"),
                "message_count": msg_count,
            })
        return result

    def get_conversation_messages(
        self, conversation_id: str, owner_id: str
    ) -> dict | None:
        """Get a conversation and its messages if owned by the user."""
        conversation = get_conversation(conversation_id)
        if conversation is None:
            return None
        if conversation.get("owner_id") != owner_id:
            return None

        messages = get_messages_by_conversation(conversation_id)
        return {
            "id": conversation.get("id", ""),
            "title": conversation.get("title", ""),
            "target": conversation.get("target"),
            "status": conversation.get("status", "active"),
            "owner_id": conversation.get("owner_id", ""),
            "created_at": conversation.get("created_at"),
            "updated_at": conversation.get("updated_at"),
            "messages": messages,
        }

    def delete_conversation(self, conversation_id: str, owner_id: str) -> bool:
        """Delete a conversation if owned by the user."""
        conversation = get_conversation(conversation_id)
        if conversation is None:
            return False
        if conversation.get("owner_id") != owner_id:
            return False
        return delete_conversation(conversation_id)

    # ------------------------------------------------------------------
    # Context gathering from assessments
    # ------------------------------------------------------------------

    def _gather_assessment_context(
        self,
        owner_id: str,
        target: str | None = None,
        include_findings: bool = True,
        include_target_context: bool = True,
    ) -> tuple[str, list[str]]:
        """Gather assessment context for AI conversation.

        Returns:
            Tuple of (context_string, list_of_warnings).
        """
        context_parts = []
        warnings = []

        if include_target_context and target:
            context_parts.append(f"TARGET: {target}")

        if include_findings:
            try:
                vulnerabilities = get_vulnerabilities_by_owner(owner_id)
                if vulnerabilities:
                    context_parts.append("\nRECENT VULNERABILITY FINDINGS:")
                    for vuln in vulnerabilities[:10]:  # Limit to 10 most recent
                        context_parts.append(
                            f"- {vuln.get('title', 'Unknown')} "
                            f"({vuln.get('severity', 'info')}) "
                            f"- {vuln.get('description', '')[:200]} "
                            f"- CWE: {vuln.get('cwe_id', 'N/A')} "
                            f"- OWASP: {vuln.get('owasp_category', 'N/A')}"
                        )
                else:
                    context_parts.append("\nRECENT VULNERABILITY FINDINGS: None")
            except Exception:
                # Database not connected or other error - continue without context
                warnings.append("Could not retrieve vulnerability findings")

        context = "\n".join(context_parts)

        # Sanitize context as untrusted data
        sanitized_context, context_warnings = prompt_guard.validate_context_data(
            context, source="assessment"
        )
        warnings.extend(context_warnings)

        return sanitized_context, warnings

    # ------------------------------------------------------------------
    # Main chat interaction
    # ------------------------------------------------------------------

    def chat(
        self,
        request: AIAssistantRequest,
        owner_id: str,
    ) -> AIAssistantResponse:
        """Process a chat message through the AI assistant.

        Applies redaction, prompt injection safeguards, context gathering,
        and provider communication.
        """
        # Check AI-specific rate limit
        _check_ai_rate_limit(owner_id)

        provider = _get_provider()
        if provider is None:
            raise AIProviderConnectionError(
                "AI provider is not configured. Set AI_API_KEY in environment."
            )

        # Sanitize user message for prompt injection
        sanitized_message, injection_warnings = prompt_guard.validate_user_message(
            request.message
        )

        # Redact sensitive data from user message
        redacted_message, redacted_fields = redactor.redact(sanitized_message)

        # Gather assessment context
        context, context_warnings = self._gather_assessment_context(
            owner_id,
            target=request.target,
            include_findings=request.include_findings,
            include_target_context=request.include_target_context,
        )

        # Build conversation history
        conversation_id = request.conversation_id
        if conversation_id:
            existing = get_conversation(conversation_id)
            if existing is None or existing.get("owner_id") != owner_id:
                raise AIProviderError(
                    "Conversation not found or not owned by this user"
                )
            conversation_messages = get_messages_by_conversation(conversation_id)
            history = []
            for msg in conversation_messages:
                history.append({
                    "role": msg.get("role", "user"),
                    "content": msg.get("content", ""),
                })
        else:
            # Create new conversation
            title = sanitized_message[:50] + (
                "..." if len(sanitized_message) > 50 else ""
            )
            new_conv = self.create_conversation(
                title=title,
                owner_id=owner_id,
                target=request.target,
            )
            conversation_id = new_conv["id"]
            history = []

        # Build system prompt with context
        system_prompt = prompt_guard.build_system_prompt()
        if context:
            system_prompt += f"\n\nCONTEXT:\n{context}"

        # Build messages for provider
        provider_messages = [{"role": "system", "content": system_prompt}]
        provider_messages.extend(history)
        provider_messages.append({"role": "user", "content": redacted_message})

        # Estimate input tokens
        input_text = " ".join(m.get("content", "") for m in provider_messages)
        input_tokens = provider.estimate_tokens(input_text)

        # Get response from provider
        import asyncio

        try:
            result = asyncio.run(
                provider.chat_completion(
                    messages=provider_messages,
                    temperature=settings.ai_temperature,
                    max_tokens=settings.ai_max_tokens,
                    stream=False,  # This endpoint returns a single JSON response.
                )
            )
        except AIProviderAuthenticationError as exc:
            raise AIProviderAuthenticationError(str(exc))
        except AIProviderRateLimitError as exc:
            raise AIProviderRateLimitError(str(exc))
        except AIProviderConnectionError as exc:
            raise AIProviderConnectionError(str(exc))
        except AIProviderError as exc:
            raise AIProviderError(str(exc))

        assistant_content = result.get("content", "")
        if not isinstance(assistant_content, str) or not assistant_content.strip():
            raise AIProviderError("Provider returned an empty response")
        output_tokens = result.get("output_tokens", 0)
        total_tokens = result.get("total_tokens", input_tokens + output_tokens)

        # Track token usage
        _track_token_usage(owner_id, input_tokens, output_tokens)

        # Save user message
        user_message_data = {
            "conversation_id": conversation_id,
            "role": "user",
            "content": sanitized_message,  # Store sanitized (not redacted) version
            "token_count": input_tokens,
            "created_at": datetime.now(timezone.utc),
        }
        create_message(user_message_data)

        # Save assistant message
        assistant_message_data = {
            "conversation_id": conversation_id,
            "role": "assistant",
            "content": assistant_content,
            "token_count": output_tokens,
            "created_at": datetime.now(timezone.utc),
        }
        create_message(assistant_message_data)

        # Update conversation
        update_conversation(
            conversation_id,
            {"updated_at": datetime.now(timezone.utc)},
        )

        # Collect all warnings
        all_warnings = injection_warnings + context_warnings

        return AIAssistantResponse(
            message=assistant_content,
            conversation_id=conversation_id,
            message_id=str(assistant_message_data.get("_id", "")),
            token_count=total_tokens,
            provider=settings.ai_provider,
            model=settings.ai_model,
            redacted_fields=redacted_fields,
            warnings=all_warnings,
        )

    def get_token_usage(self, owner_id: str) -> TokenUsage:
        """Get token usage for a user."""
        with _token_lock:
            return _token_usage.get(owner_id, TokenUsage())

    def get_suggested_questions(
        self,
        owner_id: str,
    ) -> list[dict]:
        """Generate suggested questions based on existing security findings."""
        try:
            vulnerabilities = get_vulnerabilities_by_owner(owner_id)
        except Exception:
            return []

        if not vulnerabilities:
            return [
                {
                    "id": "suggest-1",
                    "question": "What are the most common web application vulnerabilities?",
                    "category": "general",
                    "related_findings": [],
                },
                {
                    "id": "suggest-2",
                    "question": "How do I fix a missing Content-Security-Policy header?",
                    "category": "remediation",
                    "related_findings": [],
                },
            ]

        suggestions = []
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_vulns = sorted(
            vulnerabilities,
            key=lambda v: severity_order.get(v.get("severity", "info"), 99),
        )

        for i, vuln in enumerate(sorted_vulns[:5]):
            suggestions.append({
                "id": f"suggest-{i + 1}",
                "question": f"How do I remediate the {vuln.get('title', 'vulnerability')} finding?",
                "category": "remediation",
                "related_findings": [vuln.get("id", "")],
            })
        return suggestions


ai_service = AIService()
