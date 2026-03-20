class CaptchaSolver:
    async def solve_turnstile(self, sitekey: str, url: str) -> str | None:
        raise NotImplementedError
