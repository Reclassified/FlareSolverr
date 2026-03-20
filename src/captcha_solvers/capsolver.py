import asyncio
import logging
import os

import aiohttp

from captcha_solvers.base import CaptchaSolver


class CapSolverAdapter(CaptchaSolver):
    def __init__(self):
        self.api_key = os.environ.get('CAPTCHA_API_KEY', '')
        self.base_url = 'https://api.capsolver.com'

    async def solve_turnstile(self, sitekey: str, url: str) -> str | None:
        if not self.api_key:
            logging.warning("CAPTCHA_API_KEY not set for capsolver")
            return None

        logging.info("Solving Turnstile captcha via CapSolver...")
        try:
            async with aiohttp.ClientSession() as session:
                # Create task
                payload = {
                    "clientKey": self.api_key,
                    "task": {
                        "type": "AntiTurnstileTaskProxyLess",
                        "websiteURL": url,
                        "websiteKey": sitekey,
                    }
                }
                async with session.post(f"{self.base_url}/createTask", json=payload) as resp:
                    result = await resp.json()

                if result.get("errorId", 1) != 0:
                    logging.error("CapSolver createTask error: %s", result.get("errorDescription", "Unknown"))
                    return None

                task_id = result.get("taskId")
                if not task_id:
                    logging.error("CapSolver returned no taskId")
                    return None

                # Poll for result
                for _ in range(120):
                    await asyncio.sleep(2)
                    poll_payload = {
                        "clientKey": self.api_key,
                        "taskId": task_id
                    }
                    async with session.post(f"{self.base_url}/getTaskResult", json=poll_payload) as resp:
                        result = await resp.json()

                    status = result.get("status")
                    if status == "ready":
                        token = result.get("solution", {}).get("token")
                        if token:
                            logging.info("CapSolver returned Turnstile token")
                            return token
                        logging.error("CapSolver result missing token")
                        return None
                    elif status == "failed":
                        logging.error("CapSolver task failed: %s", result.get("errorDescription", "Unknown"))
                        return None

                logging.error("CapSolver polling timed out")
                return None

        except Exception as e:
            logging.error("CapSolver error: %s", str(e))
            return None
