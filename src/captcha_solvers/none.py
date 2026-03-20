from captcha_solvers.base import CaptchaSolver


class NoOpSolver(CaptchaSolver):
    async def solve_turnstile(self, sitekey: str, url: str) -> str | None:
        return None
