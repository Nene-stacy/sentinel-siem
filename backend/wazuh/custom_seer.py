
#!/usr/bin/env python3
"""Forward Wazuh JSON alerts to the SEER integration API."""

import json
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


TIMEOUT_SECONDS = 10


def main() -> int:
    """Read a Wazuh alert and deliver it to SEER."""

    # Wazuh supplies: alert-file path, API key, and webhook URL.
    if len(sys.argv) < 4:
        print(
            "Usage: custom_seer.py ALERT_FILE API_KEY HOOK_URL",
            file=sys.stderr,
        )
        return 2

    alert_file = Path(sys.argv[1])
    api_key = sys.argv[2]
    hook_url = sys.argv[3]

    if not api_key:
        print("Missing SEER integration API key", file=sys.stderr)
        return 2

    parsed_url = urlparse(hook_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        print("Invalid SEER webhook URL", file=sys.stderr)
        return 2

    try:
        with alert_file.open("r", encoding="utf-8") as file:
            alert = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"Could not read Wazuh alert JSON: {exc}",
            file=sys.stderr,
        )
        return 2

    if not isinstance(alert, dict):
        print("Wazuh alert must be a JSON object", file=sys.stderr)
        return 2

    request_body = json.dumps(alert).encode("utf-8")

    request = Request(
        hook_url,
        data=request_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-SEER-API-Key": api_key,
        },
    )

    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            if not 200 <= response.status < 300:
                print(
                    f"SEER returned HTTP {response.status}",
                    file=sys.stderr,
                )
                return 1

            print(
                f"SEER accepted Wazuh alert; HTTP {response.status}",
                file=sys.stderr,
            )
            return 0

    except HTTPError as exc:
        # Do not log the API key or the full alert payload.
        print(
            f"SEER rejected Wazuh alert; HTTP {exc.code}",
            file=sys.stderr,
        )
        return 1

    except (URLError, TimeoutError, OSError) as exc:
        print(
            f"Could not reach SEER: {exc}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
