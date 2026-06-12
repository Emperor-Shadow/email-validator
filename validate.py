import dns.resolver
import smtplib
import socket
import os
import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

API_KEY = os.getenv("API_KEY")


def get_mx_record(domain: str):
    try:
        records = dns.resolver.resolve(domain, 'MX')
        mx = sorted(records, key=lambda r: r.preference)[0]
        return str(mx.exchange).rstrip('.')
    except Exception:
        return None


def smtp_check(email: str, mx_host: str) -> dict:
    try:
        with smtplib.SMTP(timeout=10) as smtp:
            smtp.connect(mx_host, 587)
            smtp.helo("mail-validator.local")
            smtp.mail("verify@mail-validator.local")
            code, message = smtp.rcpt(email)
            smtp.quit()
            if code == 250:
                return {"deliverable": True, "detail": "Mailbox exists"}
            else:
                return {"deliverable": False, "detail": message.decode()}
    except smtplib.SMTPConnectError:
        return {"deliverable": None, "detail": "SMTP connect failed"}
    except smtplib.SMTPServerDisconnected:
        return {"deliverable": None, "detail": "Server disconnected"}
    except socket.timeout:
        return {"deliverable": None, "detail": "SMTP timeout"}
    except Exception as e:
        return {"deliverable": None, "detail": str(e)}


def validate_email(email: str) -> dict:
    email = email.strip().lower()

    if "@" not in email:
        return {"email": email, "valid": False, "deliverable": False, "detail": "Invalid email format"}

    domain = email.split("@")[1]
    mx = get_mx_record(domain)

    if not mx:
        return {"email": email, "valid": False, "deliverable": False, "detail": "No MX record found"}

    result = smtp_check(email, mx)

    return {
        "email": email,
        "valid": True,
        "deliverable": result["deliverable"],
        "detail": result["detail"]
    }


class handler(BaseHTTPRequestHandler):

    def do_GET(self):
        # Check API key
        api_key = self.headers.get("X-Api-Key")
        if api_key != API_KEY:
            self._respond(401, {"error": "Invalid API key"})
            return

        # Parse query params
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        email = params.get("email", [None])[0]

        if not email:
            self._respond(400, {"error": "Missing email parameter"})
            return

        result = validate_email(email)
        self._respond(200, result)

    def do_POST(self):
        # Check API key
        api_key = self.headers.get("X-Api-Key")
        if api_key != API_KEY:
            self._respond(401, {"error": "Invalid API key"})
            return

        # Read body
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)

        try:
            data = json.loads(body)
            emails = data.get("emails", [])
        except Exception:
            self._respond(400, {"error": "Invalid JSON body"})
            return

        if not emails:
            self._respond(400, {"error": "No emails provided"})
            return

        results = [validate_email(e) for e in emails]
        self._respond(200, results)

    def _respond(self, status: int, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, format, *args):
        pass  # suppress default logging
