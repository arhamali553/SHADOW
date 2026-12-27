"""Data models for AI-powered security assistant.

Models cover:
- AI conversation sessions and messages
- AI provider configuration and token usage tracking
- AI assistant request/response types
- Prompt injection safeguards and redaction markers
"""

from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, field_validator


class AIProvider(str, Enum):
    OPENAI = "openai"
    AZURE_OPENAI = "azure_openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    OLLAMA = "ollama"
    CUSTOM = "custom"


class MessageRole(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


class ConversationStatus(str, Enum):
    ACTIVE = "active"
    ARCHIVED = "archived"


# ---------------------------------------------------------------------------
# Conversation models
# ---------------------------------------------------------------------------

class ConversationBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    target: str | None = Field(default=None, max_length=253)
    status: ConversationStatus = ConversationStatus.ACTIVE


class ConversationCreate(ConversationBase):
    """Payload for creating a new conversation."""


class ConversationResponse(ConversationBase):
    """API response model for a conversation."""

    id: str
    owner_id: str
    created_at: datetime
    updated_at: datetime
    message_count: int = 0


# ---------------------------------------------------------------------------
# Message models
# ---------------------------------------------------------------------------

class MessageBase(BaseModel):
    role: MessageRole
    content: str = Field(..., min_length=1, max_length=10000)
    token_count: int | None = None


class MessageCreate(MessageBase):
    """Payload for creating a new message."""


class MessageResponse(MessageBase):
    """API response model for a message."""

    id: str
    conversation_id: str
    created_at: datetime


# ---------------------------------------------------------------------------
# AI request/response models
# ---------------------------------------------------------------------------

class AIAssistantRequest(BaseModel):
    """Payload for sending a message to the AI assistant."""

    message: str = Field(..., min_length=1, max_length=4000)
    conversation_id: str | None = None
    target: str | None = Field(default=None, max_length=253)
    include_findings: bool = Field(default=True)
    include_target_context: bool = Field(default=True)

    @field_validator("message")
    @classmethod
    def _validate_message(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("message must not be empty")
        return v


class AIAssistantResponse(BaseModel):
    """Response from the AI assistant."""

    message: str
    conversation_id: str
    message_id: str
    token_count: int | None = None
    provider: str
    model: str
    redacted_fields: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Suggested question models
# ---------------------------------------------------------------------------

class SuggestedQuestion(BaseModel):
    """A suggested question based on existing security findings."""

    id: str
    question: str
    category: str
    related_findings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Token usage models
# ---------------------------------------------------------------------------

class TokenUsage(BaseModel):
    """Token usage tracking for a conversation or user."""

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    request_count: int = 0
    last_request_at: datetime | None = None


class ProviderStatus(BaseModel):
    """Status of the AI provider connection."""

    provider: str
    configured: bool
    available: bool
    model: str | None = None
    error_message: str | None = None
