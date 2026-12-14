from sensor.providers import classify_hostname, match_provider


def test_exact_and_subdomain_hostnames_match():
    assert match_provider("api.openai.com") == "openai"
    assert match_provider("ws.chatgpt.com") == "openai"
    assert match_provider("API.Anthropic.com.") == "anthropic"


def test_lookalike_hostnames_do_not_match():
    assert match_provider("notchatgpt.com") is None
    assert match_provider("api.openai.com.evil.example") is None
    assert match_provider("bedrock.example.com") is None


def test_regional_bedrock_hostnames_match():
    assert match_provider("bedrock-runtime.us-east-1.amazonaws.com") == "aws_bedrock"
    assert match_provider("bedrock.eu-west-2.amazonaws.com") == "aws_bedrock"


def test_empty_hostname_returns_none():
    assert match_provider("") is None


def test_web_chat_hostnames_classified_as_web():
    assert classify_hostname("claude.ai") == ("anthropic", "web")
    assert classify_hostname("a.claude.ai") == ("anthropic", "web")
    assert classify_hostname("grok.com") == ("x_ai", "web")
    assert classify_hostname("gemini.google.com") == ("google", "web")
    assert classify_hostname("www.perplexity.ai") == ("perplexity", "web")


def test_api_hostnames_take_precedence_over_web_domains():
    assert classify_hostname("api.perplexity.ai") == ("perplexity", "api")
    assert classify_hostname("api.openai.com") == ("openai", "api")
    assert classify_hostname("api.groq.com") == ("groq", "api")


def test_unrelated_google_hosts_are_not_flagged():
    assert classify_hostname("www.google.com") is None
    assert classify_hostname("mail.google.com") is None
