"""Issues a Jitsi token to a user Authentik has signed in (DESIGN.md J6).

nginx-ingress puts /auth/login behind Authentik and passes the identity in the
X-authentik-* headers. This service signs a token for the ONE room asked for and
sends the browser back to it. Standard library only: nothing to download.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit

LIFETIME = 3600
# What encodeURIComponent leaves alone, so names match the ones Jitsi builds.
SAFE = "-_.!~*'()"
# "[tenant]room" and "*" have a meaning for Prosody; the rest breaks a URL.
FORBIDDEN = set("*/\\[]@?#&:\"'<>%")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def valid_room(room):
    return 0 < len(room) <= 200 and room.isprintable() and not FORBIDDEN & set(room)


def room_claim(room):
    """The room's name in XMPP, as jitsi-meet's getBackendSafeRoomName builds it."""
    return quote(unicodedata.normalize("NFKC", room).lower(), safe=SAFE).lower()


def make_token(secret, host, room, user_id, name, now=None):
    now = int(now or time.time())
    claims = {
        "iss": "noah", "aud": "jitsi", "sub": host, "room": room_claim(room),
        "iat": now, "exp": now + LIFETIME,
        "context": {"user": {"id": user_id, "name": name}},
    }
    signed = ".".join(b64(json.dumps(part, separators=(",", ":")).encode())
                      for part in ({"alg": "HS256", "typ": "JWT"}, claims))
    return signed + "." + b64(hmac.new(secret.encode(), signed.encode(), hashlib.sha256).digest())


class Handler(BaseHTTPRequestHandler):
    def answer(self, status, location=None):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        if location:
            self.send_header("Location", location)
        self.end_headers()

    def identity(self, field):
        # http.server decodes headers as latin-1; Authentik sends UTF-8.
        value = self.headers.get("X-authentik-" + field, "")
        return value.encode("latin-1").decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/healthz":
            return self.answer(200)
        if url.path != "/auth/login":
            return self.answer(404)
        username = self.identity("username")
        if not username:
            return self.answer(403)
        # Not parse_qs: it turns the "+" of a room name into a space.
        query = dict(part.partition("=")[::2] for part in url.query.split("&"))
        room = unquote(query.get("room", ""))
        if not valid_room(room):
            return self.answer(400)
        host = os.environ["PUBLIC_HOST"]
        token = make_token(os.environ["JWT_APP_SECRET"], host, room,
                           self.identity("uid") or username, self.identity("name") or username)
        return self.answer(302, f"https://{host}/{quote(room, safe=SAFE)}?jwt={token}")

    def log_message(self, fmt, *args):
        """Silent: the request line names rooms, and the probes would fill the log."""


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8081), Handler).serve_forever()
