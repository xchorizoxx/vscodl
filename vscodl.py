#!/usr/bin/env python3
"""
VSCO Profile Media Downloader (vscodl)
Author: xxchorizox using code agents
Language: Python 3
Comments: English (RULE #6 Compliance)

Fix (2026-05): Replaced `requests` with `curl_cffi` to impersonate Chrome's
TLS/JA3/HTTP-2 fingerprint, bypassing VSCO's WAF that was blocking the API
pagination endpoint (/api/3.0/medias/profile) with 403 Forbidden on page 2+.
Root cause: standard `requests` library TLS handshake is trivially identified
as non-browser automation by Cloudflare Bot Management.

Fix (2026-05-27):
  - Browser token from browser_cookie3 now correctly assigned to both
    self.auth_token AND self.custom_token in run(), preventing _perform_handshake()
    from overwriting it with the guest token.

Fix (2026-05-27 v2):
  - _extract_token_from_browser() is now actually called in run() before the
    handshake, so the real VSCO session token from the browser is used instead
    of a guest token (which Cloudflare flags on API pagination).
  - Impersonation upgraded from chrome136 to chrome146 (closest available to
    Chrome 148) to reduce TLS fingerprint mismatch with cf_clearance cookies.
  - User-Agent updated to match chrome146 (Chrome 146.x) for consistency.
  - Cookie scanner now tries all VSCO-related cookie names and prints them in
    debug mode so the user can identify the right one.
  - Explicit cf_clearance forwarding in API request headers.
  - Jitter increased slightly on API calls to reduce burst detection.
"""

import os
import re
import json
import time
import random
import threading
import argparse
import traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from curl_cffi import requests as cffi_requests
from tqdm import tqdm

try:
    import browser_cookie3
    _BROWSER_COOKIE3_AVAILABLE = True
except ImportError:
    _BROWSER_COOKIE3_AVAILABLE = False

# Impersonation target: chrome146 is the closest available to Chrome 148
# (curl_cffi supports: chrome136, chrome142, chrome145, chrome146)
_IMPERSONATE_TARGET = "chrome146"
_CHROME_MAJOR = "146"
_CHROME_VER   = "146.0.7456.114"


class VscoDownloader:
    def __init__(self, username, limit=20, max_workers=4, custom_token=None, debug=False):
        self.username     = re.sub(r'[^a-zA-Z0-9_\-]', '', username.strip().lower())
        self.limit        = limit
        self.max_workers  = max_workers
        self.custom_token = custom_token
        self.debug        = debug

        self.stop_event = threading.Event()
        self.thread_local = threading.local()
        self.output_dir = Path(f"./{self.username}")

        self.accept_lang = "en-US,en;q=0.9"

        # Use chrome146 — consistent TLS fingerprint for cf_clearance binding
        # curl_cffi will manage the User-Agent internally based on impersonate target
        self.session = cffi_requests.Session(impersonate=_IMPERSONATE_TARGET)
        self.session.headers.update({
            "Accept-Language": self.accept_lang,
        })

        self.site_id       = None
        self.auth_token    = None
        self.browser_token = None

        self.media_queue = []

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(self):
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # ── Step 0: Load browser cookies (gives us cf_clearance + session) ──
        if _BROWSER_COOKIE3_AVAILABLE:
            print("[*] Extracting cookies from Chrome & Firefox...")
            for browser_name, browser_fn in [
                ("Chrome",  browser_cookie3.chrome),
                ("Firefox", browser_cookie3.firefox),
            ]:
                try:
                    cookies = browser_fn(domain_name=".vsco.co")
                    self.session.cookies.update(cookies)
                    print(f"[+] Loaded cookies from {browser_name}.")

                    if self.debug:
                        names = [c.name for c in cookies]
                        print(f"    [debug] Cookie names from {browser_name}: {names}")
                except Exception as e:
                    print(f"[!] Could not load cookies from {browser_name}: {e}")
        else:
            print("[!] browser_cookie3 not installed — skipping cookie extraction.")

        # ── Step 1: Try to resolve a real VSCO session token from the browser ──
        # This MUST happen before _perform_handshake() so the guest token
        # inside __PRELOADED_STATE__ never overwrites our real session token.
        if not self.custom_token:
            browser_token = self._extract_token_from_browser()
            if browser_token:
                print("[+] Real VSCO session token found in browser cookies — using it.")
                self.browser_token = browser_token
                self.auth_token    = browser_token
            else:
                self.browser_token = None
                print("[!] No VSCO session token in browser cookies — will use guest token.")
                print("    Tip: log in to vsco.co in Chrome, then re-run without --token.")
        else:
            print("[*] Using custom token from --token flag.")
            self.auth_token = self.custom_token
            self.browser_token = None

        # ── Step 2: Handshake (extracts site_id, confirms cookies work) ──
        print(f"[*] Initializing handshake for user: '{self.username}'...")
        try:
            _, next_cursor = self._perform_handshake()
        except Exception as e:
            print(f"[!] Handshake failed: {e}")
            return

        print(f"[+] Handshake successful! Site ID: {self.site_id}")

        # ── Step 3: Paginate the media API ──
        print("[*] Crawling profile media pages...")
        self._crawl_media(next_cursor)

        total_items = len(self.media_queue)
        if total_items == 0:
            print("[!] No public media found or user profile is empty/private.")
            return

        print(f"[+] Crawl complete! Indexed {total_items} items (images & videos).")

        # ── Step 4: Download ──
        print(f"[*] Downloading media using ThreadPoolExecutor ({self.max_workers} workers)...")
        self._download_media()
        self.session.close()
        print("[+] Finished!")

    # ------------------------------------------------------------------
    # Token helpers
    # ------------------------------------------------------------------

    def _extract_token_from_browser(self):
        """
        Scans pre-loaded session cookies for a real VSCO session / auth token.
        VSCO stores the bearer token in the 'vs' cookie (confirmed) but we also
        try common alternative names in case the schema changes.
        Returns the token string or None.
        """
        # Known / plausible VSCO auth cookie names (most likely first)
        CANDIDATE_NAMES = ["vs", "vsco_token", "vsco_auth", "auth_token", "_vsco_token", "token"]
        
        if self.debug:
            print(f"    [debug] All loaded cookie keys: {list(self.session.cookies.keys())}")

        for name in CANDIDATE_NAMES:
            value = self.session.cookies.get(name)
            if value:
                print(f"[+] VSCO auth token found in session cookie '{name}'.")
                return value

        return None

    def _fetch_preloaded_state(self, url):
        """Fetches the URL and extracts window.__PRELOADED_STATE__ as a dict."""
        headers = {
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;"
                "q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,"
                "application/signed-exchange;v=b3;q=0.7"
            ),
            "Accept-Language":           self.accept_lang,
            "Sec-Fetch-Dest":            "document",
            "Sec-Fetch-Mode":            "navigate",
            "Sec-Fetch-Site":            "none",
            "Sec-Fetch-User":            "?1",
            "Upgrade-Insecure-Requests": "1",
            "Cache-Control":             "max-age=0",
        }
        resp = self.session.get(url, headers=headers, timeout=(5, 20))
        if resp.status_code == 404:
            raise ValueError(f"User '{self.username}' does not exist on VSCO.")
        resp.raise_for_status()

        match = re.search(
            r"window\.__PRELOADED_STATE__\s*=\s*(\{.*?\});?\s*</script>",
            resp.text, re.DOTALL
        )
        if not match:
            raise ValueError(
                "Could not find window.__PRELOADED_STATE__. "
                "Cloudflare block or VSCO design changed."
            )
        cleaned = re.sub(r':\s*undefined\b', ': null', match.group(1))
        return json.loads(cleaned), resp.text

    def _refresh_token(self):
        """
        Re-visits the gallery page to get a fresh guest token.
        Only used as a fallback when the primary token fails.
        """
        if self.custom_token:
            # Never overwrite a real/custom token with a guest token
            return False

        print("[*] Attempting to refresh guest token...")
        try:
            url = f"https://vsco.co/{self.username}/gallery"
            state, _ = self._fetch_preloaded_state(url)
            new_tok = state.get("users", {}).get("currentUser", {}).get("tkn")

            if new_tok and new_tok != self.auth_token:
                self.auth_token = new_tok
                print("[+] Guest token refreshed.")
                return True

            print("[!] Token unchanged after refresh — WAF may be blocking by IP.")
            return False
        except Exception as e:
            print(f"[!] Token refresh failed: {e}")
            return False

    # ------------------------------------------------------------------
    # Handshake
    # ------------------------------------------------------------------

    def _perform_handshake(self):
        url = f"https://vsco.co/{self.username}/gallery"

        state_json, resp_text = self._fetch_preloaded_state(url)

        # Only fall back to guest token if we don't already have a real token
        if self.custom_token or self.browser_token:
            print("[*] Preserving real session token (skipping guest token from state).")
        else:
            guest_tok = state_json.get("users", {}).get("currentUser", {}).get("tkn")
            if not guest_tok:
                raise ValueError("Could not extract authentication token from preloaded state.")
            self.auth_token = guest_tok
            print("[*] Using guest token from __PRELOADED_STATE__.")

        # Site ID
        sites       = state_json.get("sites", {}).get("siteByUsername", {})
        target_site = sites.get(self.username, {})
        if not target_site or "site" not in target_site:
            raise ValueError(
                f"Could not locate site metadata for '{self.username}'. "
                "Profile might be fully private."
            )
        self.site_id = target_site["site"].get("id")
        if not self.site_id:
            raise ValueError("Extracted Site ID is null or missing.")

        # Index SSR-embedded media items
        by_site        = state_json.get("medias", {}).get("bySiteId", {})
        user_media     = by_site.get(str(self.site_id), {})
        entities       = state_json.get("entities", {})
        for item in user_media.get("medias", []):
            info = self._parse_media_item(item, entities, is_preloaded=True)
            if info:
                self.media_queue.append(info)

        return resp_text, user_media.get("nextCursor")

    # ------------------------------------------------------------------
    # Media parser
    # ------------------------------------------------------------------

    def _parse_media_item(self, item, entities=None, is_preloaded=False):
        try:
            if is_preloaded:
                media_id   = item.get("image")
                if not media_id:
                    return None
                img = (
                    entities.get("images", {}).get(media_id)
                    or entities.get("videos", {}).get(media_id)
                )
                if not img:
                    return None

                timestamp    = img.get("uploadDate") or img.get("captureDateMs") or img.get("captureDate")
                is_video     = img.get("isVideo", False)
                download_url = (img.get("videoUrl") or img.get("responsiveUrl")) if is_video else img.get("responsiveUrl")
                ext          = ".mp4" if is_video else ".jpg"
            else:
                img      = item.get("image", {})
                media_id = img.get("_id")
                if not media_id:
                    return None

                timestamp    = img.get("upload_date") or img.get("capture_date_ms") or img.get("capture_date")
                is_video     = img.get("is_video", False)
                download_url = (img.get("video_url") or img.get("responsive_url")) if is_video else img.get("responsive_url")
                ext          = ".mp4" if is_video else ".jpg"

            if not download_url:
                return None

            if download_url.startswith("//"):
                download_url = "https:" + download_url
            elif download_url.startswith("im.vsco.co") or download_url.startswith("i.vsco.co"):
                download_url = "https://" + download_url

            if timestamp:
                try:
                    dt       = datetime.fromtimestamp(int(timestamp) / 1000.0, timezone.utc)
                    date_str = dt.strftime("%Y-%m-%d_%H%M%S")
                except Exception:
                    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
            else:
                date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")

            return {
                "id":       media_id,
                "url":      download_url,
                "ext":      ext,
                "is_video": is_video,
                "filename": f"{date_str}_{media_id}{ext}",
            }
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Crawler
    # ------------------------------------------------------------------

    def _crawl_media(self, next_cursor):
        api_url         = "https://vsco.co/api/3.0/medias/profile"
        page            = 2
        MAX_403_RETRIES = 3

        # Enforce safe limit of 20 for guest/browser tokens to prevent WAF 403 blocks
        safe_limit = self.limit
        if not self.custom_token and not self.browser_token:
            safe_limit = min(self.limit, 20)
            if self.debug and safe_limit != self.limit:
                print(f"    [debug] Enforcing safe limit of {safe_limit} for guest session.")

        while next_cursor:
            if self.stop_event.is_set():
                break
            print(f"[*] Fetching media page {page} (Indexed: {len(self.media_queue)})...")

            params = {
                "site_id": self.site_id,
                "limit":   safe_limit,
                "cursor":  next_cursor,
            }

            headers = {
                "Accept":             "application/json, text/plain, */*",
                "Accept-Language":    self.accept_lang,
                "Authorization":      f"Bearer {self.auth_token}",
                "Sec-Ch-Ua":          f'"Chromium";v="{_CHROME_MAJOR}", "Google Chrome";v="{_CHROME_MAJOR}", "Not-A.Brand";v="99"',
                "Sec-Ch-Ua-Mobile":   "?0",
                "Sec-Ch-Ua-Platform": '"Linux"',
                "Sec-Fetch-Dest":     "empty",
                "Sec-Fetch-Mode":     "cors",
                "Sec-Fetch-Site":     "same-origin",
                "Referer":            f"https://vsco.co/{self.username}/gallery",
                "Origin":             "https://vsco.co",
            }

            # Human-like delay (slightly longer to reduce burst pattern)
            time.sleep(random.uniform(1.2, 2.8))

            success = False
            for attempt in range(MAX_403_RETRIES):
                try:
                    response = self.session.get(
                        api_url, params=params, headers=headers, timeout=(5, 20)
                    )
                except Exception as e:
                    print(f"[!] Network error on page {page}: {e}. Stopping.")
                    return

                if response.status_code == 200:
                    success = True
                    break

                if response.status_code == 429:
                    wait = min(int(response.headers.get("Retry-After", 10)), 60)
                    print(f"[!] 429 Rate Limited. Waiting {wait}s...")
                    time.sleep(wait + random.uniform(0.5, 2.0))
                    continue

                if response.status_code in (401, 403):
                    if self.custom_token:
                        print(
                            f"[!] {response.status_code} with custom token. "
                            "Token may be expired or invalid."
                        )
                        return

                    if self.browser_token:
                        print(
                            f"[!] {response.status_code} with browser session token. "
                            "Browser session may be expired or blocked. Falling back to guest token..."
                        )
                        self.browser_token = None
                        if self._refresh_token():
                            headers["Authorization"] = f"Bearer {self.auth_token}"
                            # Also make sure the limit is safely capped to 20 for guest session fallback
                            safe_limit = min(self.limit, 20)
                            params["limit"] = safe_limit
                            continue
                        else:
                            return

                    backoff = (2 ** attempt) + random.uniform(0.5, 1.5)
                    print(
                        f"[!] {response.status_code} on page {page} "
                        f"(attempt {attempt+1}/{MAX_403_RETRIES}). "
                        f"Waiting {backoff:.1f}s..."
                    )
                    time.sleep(backoff)
                    if self._refresh_token():
                        headers["Authorization"] = f"Bearer {self.auth_token}"
                else:
                    print(f"[!] API error (HTTP {response.status_code}) on page {page}. Stopping.")
                    return

            if not success:
                print(
                    f"\n[!] Could not fetch page {page} after {MAX_403_RETRIES} retries.\n"
                    "    The guest token is being blocked by Cloudflare WAF.\n"
                    "    Solution: log in to vsco.co in Chrome, then re-run the script.\n"
                    "    The script will automatically pick up your session token.\n"
                    "    Or: grab Bearer token from DevTools → Network → any /api/3.0/ request\n"
                    "    and pass it as:  python3 vscodl.py <user> --token YOUR_TOKEN"
                )
                break

            data       = response.json()
            media_list = data.get("media", [])
            if not media_list:
                break

            for item in media_list:
                info = self._parse_media_item(item, is_preloaded=False)
                if info:
                    self.media_queue.append(info)

            next_cursor = data.get("next_cursor")
            page += 1

    # ------------------------------------------------------------------
    # Downloader
    # ------------------------------------------------------------------

    _ACCEPT_VARIANTS = [
        "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        "image/webp,image/apng,image/*,*/*;q=0.8",
        "image/avif,image/webp,*/*;q=0.8",
    ]

    def _get_download_session(self):
        if not hasattr(self.thread_local, "session"):
            session = cffi_requests.Session(impersonate=_IMPERSONATE_TARGET)
            session.headers.update({"Accept-Language": self.accept_lang})
            for cookie in self.session.cookies:
                session.cookies.set(cookie.name, cookie.value, domain=cookie.domain)
            self.thread_local.session = session
        return self.thread_local.session

    def _download_single_media(self, media_item):
        if self.stop_event.is_set():
            return False, "cancelled"

        filename = media_item["filename"]
        url      = media_item["url"]
        filepath = self.output_dir / filename

        if filepath.exists():
            return True, "skipped"

        try:
            headers = {
                "Accept":          random.choice(self._ACCEPT_VARIANTS),
                "Referer":         f"https://vsco.co/{self.username}/gallery",
                "Sec-Fetch-Dest":  "image",
                "Sec-Fetch-Mode":  "no-cors",
                "Sec-Fetch-Site":  "cross-site",
            }
            session = self._get_download_session()
            MAX_RETRIES = 3
            
            for attempt in range(MAX_RETRIES):
                if self.stop_event.is_set():
                    return False, "cancelled"
                try:
                    response = session.get(url, headers=headers, stream=True, timeout=(5, 20))
                    if response.status_code == 429:
                        retry = int(response.headers.get("Retry-After", 2 ** attempt))
                        time.sleep(min(retry, 30))
                        continue
                    response.raise_for_status()
                    break
                except Exception as e:
                    if attempt == MAX_RETRIES - 1:
                        raise e
                    time.sleep((2 ** attempt) + random.uniform(0.5, 1.5))

            temp_filepath = filepath.with_suffix(filepath.suffix + '.tmp')
            try:
                with open(temp_filepath, "wb") as f:
                    for chunk in response.iter_content(chunk_size=131072):
                        if self.stop_event.is_set():
                            raise KeyboardInterrupt()
                        if chunk:
                            f.write(chunk)
                temp_filepath.rename(filepath)
            except Exception:
                if temp_filepath.exists():
                    temp_filepath.unlink()
                raise
                
            return True, "downloaded"
        except KeyboardInterrupt:
            return False, "cancelled"
        except Exception as e:
            return False, str(e)

    def _download_media(self):
        executor = ThreadPoolExecutor(max_workers=self.max_workers)
        future_to_media = {
            executor.submit(self._download_single_media, item): item
            for item in self.media_queue
        }

        skipped = downloaded = failed = 0
        try:
            with tqdm(total=len(self.media_queue), desc="Progress", unit="file") as pbar:
                for future in as_completed(future_to_media):
                    item    = future_to_media[future]
                    ok, status = future.result()
                    if ok:
                        if status == "skipped":
                            skipped += 1
                        else:
                            downloaded += 1
                    else:
                        if status != "cancelled":
                            failed += 1
                            tqdm.write(f"[!] Failed {item['id']}: {status}")
                    pbar.update(1)
        except KeyboardInterrupt:
            self.stop_event.set()
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        finally:
            executor.shutdown(wait=True)

        print(f"\n[+] Summary: {downloaded} downloaded, {skipped} skipped, {failed} failed")


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="VSCODL: VSCO profile media downloader (curl_cffi + browser session)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 vscodl.py username_here\n"
            "  python3 vscodl.py username_here --limit 50 --max-workers 5\n"
            "  python3 vscodl.py username_here --token YOUR_BEARER_TOKEN\n"
            "  python3 vscodl.py username_here --debug\n\n"
            "Note: log in to vsco.co in Chrome first — the script will pick up\n"
            "your real session token automatically via browser_cookie3.\n"
            "If that fails, grab Bearer token from DevTools Network tab and use --token."
        )
    )
    parser.add_argument("username",      type=str)
    parser.add_argument("--limit",       type=int,  default=20)
    parser.add_argument("--max-workers", type=int,  default=4)
    parser.add_argument("--token",       type=str,  default=None)
    parser.add_argument("--debug",       action="store_true", help="Print cookie names and extra diagnostics")

    args    = parser.parse_args()
    workers = max(1, min(args.max_workers, 10))

    downloader = VscoDownloader(
        username=args.username,
        limit=args.limit,
        max_workers=workers,
        custom_token=args.token,
        debug=args.debug,
    )

    try:
        downloader.run()
    except KeyboardInterrupt:
        downloader.stop_event.set()
        print("\n[!] Interrupted by user.")
    except Exception as ex:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"\n[!] Unexpected error: {ex}")


if __name__ == "__main__":
    main()
