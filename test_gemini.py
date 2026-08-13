"""Manual Gemini smoke check (not executed during pytest collection)."""

from google import genai

from app.config.settings import get_settings


def main() -> int:
    settings = get_settings()
    if not settings.gemini_api_key:
        print("GEMINI_API_KEY is not configured")
        return 1
    client = genai.Client(api_key=settings.gemini_api_key)
    response = client.models.generate_content(
        model=settings.gemini_model,
        contents="Reply with exactly: Gemini API connection successful!",
    )
    print(f"Model Used: {settings.gemini_model}")
    print(f"Response: {response.text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
