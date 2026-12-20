"""Optional VirusTotal v3 hash lookup. Only the SHA-256 leaves the machine — never the file."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

API = "https://www.virustotal.com/api/v3/files/{}"
MAX_ANSWER = 4 << 20     # a file report is a few hundred KB; anything bigger is not read


class VTError(RuntimeError):
    pass


def lookup(sha256: str, api_key: str, timeout: float = 15) -> dict | None:
    """Detection summary for a hash, or None if VirusTotal has never seen it."""
    req = urllib.request.Request(API.format(sha256), headers={"x-apikey": api_key, "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(MAX_ANSWER + 1)
        if len(body) > MAX_ANSWER:
            raise VTError(f"answer larger than {MAX_ANSWER >> 20} MB, not read")
        doc = json.loads(body)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise VTError(f"HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise VTError(str(e.reason)) from None
    except (ValueError, RecursionError):
        raise VTError("answer is not JSON") from None
    except OSError as e:
        raise VTError(str(e)) from None
    return summarize(doc)


def summarize(doc) -> dict:
    """The detection summary of a VirusTotal file report; a field of the wrong type counts as absent."""
    obj = lambda v: v if isinstance(v, dict) else {}
    num = lambda v: v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
    attrs = obj(obj(obj(doc).get("data")).get("attributes"))
    stats = obj(attrs.get("last_analysis_stats"))
    label = obj(attrs.get("popular_threat_classification")).get("suggested_threat_label")
    return {
        "malicious": num(stats.get("malicious")),
        "suspicious": num(stats.get("suspicious")),
        "engines": sum(num(v) for v in stats.values()),
        "label": label[:200] if isinstance(label, str) else None,
    }
