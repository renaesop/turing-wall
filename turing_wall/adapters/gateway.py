import httpx


class Caddy:
    """Replace only our in-memory rule set. Never rewrite Caddy's other routes."""

    def __init__(self, url):
        self.url = url.rstrip("/") + "/turing-wall/rules"

    def sync(self, rules, now, samples):
        payload = {
            "until": now + 90,
            "rules": [
                dict(
                    rule_id=r["id"],
                    action=r["action"],
                    expression=r["expression"],
                    expires=r["expires"],
                )
                for r in rules
                if r["expires"] > now
            ],
            "samples": samples,
        }
        resp = httpx.put(self.url, json=payload, timeout=3, trust_env=False)
        resp.raise_for_status()
        if resp.json().get("count") != len(payload["rules"]):
            raise ValueError("bad gateway acknowledgement")
