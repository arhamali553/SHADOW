"""AI security assistant API routes."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.rate_limiter import rate_limiter
from app.core.dependencies import get_current_user
from app.services.ai.ai_service import ai_service
from app.services.ai.provider import (
    AIProviderAuthenticationError,
    AIProviderConnectionError,
    AIProviderError,
    AIProviderRateLimitError,
)
from app.models.ai import (
    AIAssistantRequest,
    AIAssistantResponse,
    ConversationResponse,
    MessageResponse,
    ProviderStatus,
    TokenUsage,
)

router = APIRouter(prefix="/ai", tags=["ai"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


# ---------------------------------------------------------------------------
# Provider status
# ---------------------------------------------------------------------------

@router.get(
    "/connection",
    response_model=ProviderStatus,
    summary="Check AI provider connection status",
    description="Check connectivity to the configured AI provider. "
    "Returns provider status without claiming success.",
)
async def ai_connection(
    current_user: dict = Depends(get_current_user),
) -> ProviderStatus:
    _check_rate_limit(current_user["id"])
    return await ai_service.get_provider_status()


# ---------------------------------------------------------------------------
# Conversation management
# ---------------------------------------------------------------------------

@router.post(
    "/conversations",
    response_model=ConversationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new AI conversation",
    description="Create a new conversation with the AI security assistant.",
)
async def create_conversation(
    title: str,
    target: Optional[str] = Query(
        None, description="Optional target host for context"
    ),
    current_user: dict = Depends(get_current_user),
) -> ConversationResponse:
    _check_rate_limit(current_user["id"])
    result = ai_service.create_conversation(
        title=title,
        owner_id=current_user["id"],
        target=target,
    )
    return ConversationResponse(**result)


@router.get(
    "/conversations",
    response_model=List[ConversationResponse],
    summary="List AI conversations",
    description="List all AI conversations owned by the current user.",
)
async def list_conversations(
    current_user: dict = Depends(get_current_user),
) -> List[ConversationResponse]:
    _check_rate_limit(current_user["id"])
    conversations = ai_service.list_conversations(current_user["id"])
    return [ConversationResponse(**c) for c in conversations]


@router.get(
    "/conversations/{conversation_id}",
    response_model=dict,
    summary="Get conversation with messages",
    description="Get a conversation and its message history.",
)
async def get_conversation(
    conversation_id: str,
    current_user: dict = Depends(get_current_user),
) -> dict:
    _check_rate_limit(current_user["id"])
    result = ai_service.get_conversation_messages(
        conversation_id, current_user["id"]
    )
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found or not owned by this user",
        )
    return result


@router.delete(
    "/conversations/{conversation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an AI conversation",
    description="Delete a conversation and its messages.",
)
async def delete_conversation(
    conversation_id: str,
    current_user: dict = Depends(get_current_user),
) -> None:
    _check_rate_limit(current_user["id"])
    success = ai_service.delete_conversation(
        conversation_id, current_user["id"]
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found or not owned by this user",
        )


# ---------------------------------------------------------------------------
# Chat interaction
# ---------------------------------------------------------------------------

@router.post(
    "/chat",
    response_model=AIAssistantResponse,
    summary="Send a message to the AI assistant",
    description="Send a message to the AI security assistant. The assistant "
    "can analyze findings, explain vulnerabilities, and recommend remediation.",
)
async def chat_with_ai(
    request: AIAssistantRequest,
    current_user: dict = Depends(get_current_user),
) -> AIAssistantResponse:
    _check_rate_limit(current_user["id"])
    try:
        result = ai_service.chat(request, current_user["id"])
    except AIProviderAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        )
    except AIProviderRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        )
    except AIProviderConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    except AIProviderError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        )
    return result


@router.get(
    "/suggested-questions",
    response_model=List[dict],
    summary="Get suggested questions",
    description="Get suggested questions based on existing security findings.",
)
async def get_suggested_questions(
    current_user: dict = Depends(get_current_user),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    return ai_service.get_suggested_questions(current_user["id"])


# ---------------------------------------------------------------------------
# Token usage
# ---------------------------------------------------------------------------

@router.get(
    "/token-usage",
    response_model=TokenUsage,
    summary="Get AI token usage",
    description="Get token usage statistics for the current user.",
)
async def get_token_usage(
    current_user: dict = Depends(get_current_user),
) -> TokenUsage:
    _check_rate_limit(current_user["id"])
    return ai_service.get_token_usage(current_user["id"])
