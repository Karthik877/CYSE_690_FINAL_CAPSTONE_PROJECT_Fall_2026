"""Known LLM provider hostname patterns, split into API endpoints and browser chat sites."""

from fnmatch import fnmatchcase

LLM_PROVIDERS = {
    "openai": {
        "api": ["api.openai.com"],
        "web": ["chatgpt.com", "chat.openai.com"],
    },
    "anthropic": {
        "api": ["api.anthropic.com"],
        "web": ["claude.ai"],
    },
    "google": {
        "api": [
            "generativelanguage.googleapis.com",
            "aiplatform.googleapis.com",
        ],
        "web": ["gemini.google.com", "aistudio.google.com"],
    },
    "azure_openai": {
        "api": ["openai.azure.com"],
        "web": [],
    },
    "aws_bedrock": {
        "api": [
            "bedrock-runtime.*.amazonaws.com",
            "bedrock.*.amazonaws.com",
        ],
        "web": [],
    },
    "cohere": {
        "api": ["api.cohere.ai", "api.cohere.com"],
        "web": [],
    },
    "mistral": {
        "api": ["api.mistral.ai"],
        "web": ["chat.mistral.ai"],
    },
    "perplexity": {
        "api": ["api.perplexity.ai"],
        "web": ["perplexity.ai"],
    },
    "huggingface": {
        "api": ["api-inference.huggingface.co", "router.huggingface.co"],
        "web": ["huggingface.co"],
    },
    "together_ai": {
        "api": ["api.together.xyz"],
        "web": [],
    },
    "groq": {
        "api": ["api.groq.com"],
        "web": ["chat.groq.com", "console.groq.com"],
    },
    "x_ai": {
        "api": ["api.x.ai"],
        "web": ["grok.com"],
    },
    "deepseek": {
        "api": ["api.deepseek.com"],
        "web": ["chat.deepseek.com"],
    },
    "microsoft_copilot": {
        "api": [],
        "web": ["copilot.microsoft.com"],
    },
    "meta": {
        "api": [],
        "web": ["meta.ai"],
    },
    "replicate": {
        "api": ["api.replicate.com"],
        "web": [],
    },
    "ai21": {
        "api": ["api.ai21.com"],
        "web": [],
    },
}

USAGE_TYPES = ("api", "web")

# Names people know the providers by, for the dashboard.
PROVIDER_NAMES = {
    "openai": "OpenAI (ChatGPT)",
    "anthropic": "Anthropic (Claude)",
    "google": "Google (Gemini)",
    "azure_openai": "Azure OpenAI",
    "aws_bedrock": "AWS Bedrock",
    "cohere": "Cohere",
    "mistral": "Mistral",
    "perplexity": "Perplexity",
    "huggingface": "Hugging Face",
    "together_ai": "Together AI",
    "groq": "Groq",
    "x_ai": "xAI (Grok)",
    "deepseek": "DeepSeek",
    "microsoft_copilot": "Microsoft Copilot",
    "meta": "Meta AI",
    "replicate": "Replicate",
    "ai21": "AI21 Labs",
}


def _matches(hostname: str, pattern: str) -> bool:
    if "*" in pattern:
        return fnmatchcase(hostname, pattern)
    return hostname == pattern or hostname.endswith("." + pattern)


def classify_hostname(hostname: str) -> tuple[str, str] | None:
    """Return (provider, usage_type) if hostname belongs to a known LLM provider, else None."""
    if not hostname:
        return None
    hostname = hostname.lower().rstrip(".")
    for usage_type in USAGE_TYPES:
        for provider, patterns in LLM_PROVIDERS.items():
            for pattern in patterns[usage_type]:
                if _matches(hostname, pattern):
                    return provider, usage_type
    return None


def match_provider(hostname: str) -> str | None:
    """Return the provider name if hostname matches a known LLM pattern, else None."""
    match = classify_hostname(hostname)
    return match[0] if match else None
